//! Shared worker disk/CPU reservations and conservative process observations.
//!
//! The version-one ledger is shared with previously deployed workers. A live
//! process group keeps its entire reservation, even if its original leader
//! disappeared or its numeric PID was reused. Only a complete census or a
//! different verified boot can retire a record; age never grants authority.
//!
//! No record outlives its boot, so nothing here waits for the disk. A crash
//! may leave the ledger unreadable; if it was last written before this boot,
//! it holds no live record and counts as empty.

use super::{Failure, Result};
use rch_common::types::{
    BuildCpuReservation, BuildDiskBudget, BuildDiskReservation, BuildMemoryNeed,
    BuildMemoryReservation, SeparateStagingDisk,
};
use rustix::fd::OwnedFd;
use rustix::fs::{AtFlags, FileType, FlockOperation, Mode, OFlags, Stat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

const MAX_LEDGER_BYTES: usize = 2 * 1024 * 1024;
const MAX_RESERVATIONS: usize = 4096;
const MAX_WRITTEN_BYTES: u64 = 1024;
/// Twice the longest pause between two output walks. An older count may miss
/// deletions, and a supervisor that stopped counting earns nothing.
const MAX_WRITTEN_AGE: Duration = Duration::from_secs(60);
#[cfg(target_os = "linux")]
const MAX_PROCESS_RECORD_BYTES: u64 = 8192;
const FILE_FLAGS: OFlags = OFlags::NOFOLLOW
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NOCTTY);
static NEXT_TEMPORARY: AtomicU64 = AtomicU64::new(0);

pub(super) type Samples = BTreeMap<u64, u64>;
pub(super) type Sample = (Samples, Instant);
pub(super) type Snapshot = BTreeMap<u32, ProcessRecord>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ProcessRecord {
    pub pid: u32,
    pub parent: u32,
    pub group: u32,
    pub state: char,
    pub start: Option<String>,
}

impl ProcessRecord {
    pub(super) fn is_alive(&self) -> bool {
        !matches!(self.state, 'Z' | 'X' | 'x')
    }
}

#[derive(Clone, Debug)]
pub(super) struct Reservation {
    pub boot: String,
    pub group: u32,
    pub leader_start: String,
    pub devices: BTreeSet<u64>,
    pub budget: u64,
    pub floor: u64,
    pub cpu: Option<CpuReservation>,
    pub memory: Option<MemoryReservation>,
    /// The room held for this build during its upload, which becomes its own.
    pub takes_over: Option<Hold>,
    /// The target pool whose source folder this build uses (bd-ljbuy).
    pub overlay_pool: Option<String>,
}

/// Names the entry of a process that holds room for a build while the source
/// is still on its way (bd-xehux.3).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Hold {
    boot: String,
    group: u64,
    leader_start: String,
}

impl Hold {
    fn is(&self, entry: &Entry) -> bool {
        self.boot == entry.boot
            && self.group == entry.group
            && self.leader_start == entry.leader_start
    }
}

impl From<&Reservation> for Hold {
    fn from(reservation: &Reservation) -> Self {
        Self {
            boot: reservation.boot.clone(),
            group: u64::from(reservation.group),
            leader_start: reservation.leader_start.clone(),
        }
    }
}

/// Capacity is observed by the worker, never supplied by a dispatcher.
#[derive(Clone, Copy, Debug)]
pub(super) struct CpuReservation {
    pub slots: u32,
    pub capacity: u32,
    /// Refuse the build when the slots do not fit, instead of only recording
    /// them.
    pub required: bool,
}

impl CpuReservation {
    /// The one slot of a source upload's receiver. Without it the upload would
    /// count as an unknown old build and take [`LEGACY_CPU_SLOTS`] from others.
    /// It is never refused for CPU: the slots its own build needs are asked for
    /// by the held room and by the launch.
    pub(super) fn for_source_upload() -> Result<Self> {
        Ok(Self {
            required: false,
            ..Self::for_worker(1)?
        })
    }

    pub(super) fn for_worker(slots: u32) -> Result<Self> {
        let unavailable = |detail| {
            let mut failure = Failure::unavailable(detail);
            failure.cpu = Some(CpuRefusal {
                requested_slots: slots,
                capacity_slots: 0,
                reserved_slots: 0,
                memory: None,
            });
            failure
        };
        let capacity = build_slots().map_err(unavailable)?;
        if slots == 0 || capacity == 0 {
            return Err(unavailable("invalid worker CPU reservation".to_owned()));
        }
        Ok(Self {
            slots,
            capacity,
            required: true,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct MemoryReservation {
    pub need: BuildMemoryNeed,
    /// Observed by the worker. `None` where that is not possible.
    pub capacity: Option<u64>,
}

impl MemoryReservation {
    pub(super) fn for_worker(need: BuildMemoryNeed) -> Self {
        let capacity = memory_capacity();
        Self { need, capacity }
    }
}

/// RAM that builds may hold here together: all but a sixteenth, which the
/// system needs. Swap does not count. A machine that lives on it is slow for
/// every build, and its last pages are gone when the kernel starts to kill.
fn memory_capacity() -> Option<u64> {
    let ram = rch_telemetry::collect::memory::MemoryInfo::read_from_proc().ok()?;
    let ram = ram.total_kb.checked_mul(1024)?;
    Some(ram - ram / 16).filter(|bytes| *bytes > 0)
}

/// CPU slots that builds may hold here together: one for each CPU, or fewer if
/// the worker's owner says so.
fn build_slots() -> std::result::Result<u32, String> {
    let cpus = std::thread::available_parallelism()
        .map_err(|error| format!("worker CPU capacity unavailable: {error}"))?;
    let cpus = u32::try_from(cpus.get())
        .map_err(|_| "worker CPU capacity exceeds supported range".to_owned())?;
    // A mistake in the file must not take the worker away. The capability
    // report shows it.
    let limit = slot_limit().ok().flatten();
    Ok(limit.map_or(cpus, |limit| cpus.min(limit.get())))
}

/// `build_slots` from `~/.config/rch/worker.toml` of the login that receives
/// the builds (bd-hucur). Each login has its own ledger, and so its own limit.
pub(crate) fn slot_limit() -> std::result::Result<Option<NonZeroU32>, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WorkerFile {
        build_slots: Option<NonZeroU32>,
    }
    let Some(home) = dirs::home_dir() else {
        return Ok(None);
    };
    let path = home.join(".config/rch/worker.toml");
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("{} is not applied: {error}", path.display())),
    };
    toml::from_str::<WorkerFile>(&text)
        .map(|file| file.build_slots)
        .map_err(|error| format!("{} is not applied: {}", path.display(), error.message()))
}

#[derive(Clone, Copy, Debug)]
pub(super) struct CpuRefusal {
    pub requested_slots: u32,
    pub capacity_slots: u32,
    pub reserved_slots: u64,
    /// The memory asked for, if it is what does not fit.
    pub memory: Option<MemoryRefusal>,
}

impl CpuRefusal {
    fn fits(self) -> bool {
        self.memory.is_none()
            && self.reserved_slots + u64::from(self.requested_slots)
                <= u64::from(self.capacity_slots)
    }

    fn failure(self) -> Failure {
        let detail = match self.memory {
            Some(memory) => {
                let gib = |bytes: u64| bytes as f64 / BuildDiskBudget::GIB as f64;
                format!(
                    "this command needed {:.1} GiB of RAM before, and the builds here reserve \
                     {:.1} of {:.1} GiB",
                    gib(memory.requested_bytes),
                    gib(memory.reserved_bytes),
                    gib(memory.capacity_bytes),
                )
            }
            None => "worker CPU capacity cannot cover active build reservations".to_owned(),
        };
        let mut failure = Failure::new("capacity_busy", 0, 0, detail);
        failure.cpu = Some(self);
        failure
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(super) struct MemoryRefusal {
    pub requested_bytes: u64,
    pub capacity_bytes: u64,
    pub reserved_bytes: u64,
}

pub(super) struct Admission {
    pub free: Samples,
    pub floors: Samples,
    pub sampled_at: Instant,
}

/// What a running build has written, published by its own supervisor in a small
/// file beside the ledger.
///
/// Free space already shows these bytes, so holding them back a second time
/// keeps usable space idle until the build ends (bd-xpan4.1). The record is a
/// hint: if it is missing, old or unreadable, the build is charged its whole
/// budget as before. It therefore needs neither the ledger's lock nor a flush.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct Written {
    boot: String,
    group: u64,
    leader_start: String,
    device: u64,
    /// Free space there when the build was admitted.
    free_at_admission: u64,
    /// Free space there with `bytes` written. More of it now means that
    /// someone, perhaps this build, has deleted files since.
    free_at_count: u64,
    /// What the build's output has grown by since then, never its peak: a
    /// build may write again what it deleted.
    bytes: u64,
    /// `control_clock::continuous_ns` after the walk that counted `bytes`.
    counted_at_ns: u64,
}

impl Written {
    /// `None` for output on several filesystems: the walk does not say how
    /// much went to which.
    pub(super) fn new(reservation: &Reservation, admission: &Admission) -> Option<Self> {
        let mut devices = reservation.devices.iter();
        let (Some(&device), None) = (devices.next(), devices.next()) else {
            return None;
        };
        Some(Self {
            boot: reservation.boot.clone(),
            group: u64::from(reservation.group),
            leader_start: reservation.leader_start.clone(),
            device,
            free_at_admission: *admission.free.get(&device)?,
            free_at_count: 0,
            bytes: 0,
            counted_at_ns: 0,
        })
    }

    pub(super) fn counted(&self, bytes: u64, free: &Samples) -> Option<Self> {
        Some(Self {
            bytes,
            free_at_count: *free.get(&self.device)?,
            counted_at_ns: crate::control_clock::continuous_ns().ok()?,
            ..self.clone()
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct Entry {
    boot: String,
    group: u64,
    leader_start: String,
    devices: Vec<u64>,
    budget: u64,
    floor: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cpu_slots: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cpu_capacity: Option<u32>,
    /// Absent if nothing is known about the build's command, and for builds of
    /// older dispatchers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    memory_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    overlay_pool: Option<String>,
    /// From the build's own file, never from the shared ledger.
    #[serde(skip)]
    written: Option<Written>,
    // Older readers retain entry fields they do not interpret. Preserve that
    // property when compacting the same shared ledger under its original lock.
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

impl Entry {
    fn validate(&self) -> Result<()> {
        if !canonical_boot(&self.boot)
            || !(2..=i64::MAX as u64).contains(&self.group)
            || !(1..=i64::MAX as u64).contains(&self.budget)
            || self.floor > i64::MAX as u64
            || self.leader_start.is_empty()
            || self.devices.is_empty()
        {
            return Err(Failure::unavailable("invalid worker disk reservation"));
        }
        if !matches!(
            (self.cpu_slots, self.cpu_capacity),
            (None, None) | (Some(1..), Some(1..))
        ) {
            return Err(Failure::unavailable("invalid worker CPU reservation"));
        }
        Ok(())
    }

    fn alive(&self, boot: &str, groups: &BTreeSet<u64>) -> bool {
        self.boot == boot && groups.contains(&self.group)
    }
}

impl From<&Reservation> for Entry {
    fn from(reservation: &Reservation) -> Self {
        Self {
            boot: reservation.boot.clone(),
            group: u64::from(reservation.group),
            leader_start: reservation.leader_start.clone(),
            devices: reservation.devices.iter().copied().collect(),
            budget: reservation.budget,
            floor: reservation.floor,
            cpu_slots: reservation.cpu.map(|cpu| cpu.slots),
            cpu_capacity: reservation.cpu.map(|cpu| cpu.capacity),
            memory_bytes: reservation.memory.map(|memory| memory.need.bytes.get()),
            overlay_pool: reservation.overlay_pool.clone(),
            written: None,
            extra: BTreeMap::new(),
        }
    }
}

#[derive(Deserialize, Serialize)]
struct Ledger {
    version: u64,
    entries: Vec<Entry>,
}

fn canonical_boot(boot: &str) -> bool {
    boot.len() == 36
        && boot.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
}

fn same_inode(left: &Stat, right: &Stat) -> bool {
    left.st_dev == right.st_dev && left.st_ino == right.st_ino
}

fn same_snapshot(left: &Stat, right: &Stat) -> bool {
    same_inode(left, right)
        && left.st_mode == right.st_mode
        && left.st_uid == right.st_uid
        && left.st_gid == right.st_gid
        && left.st_nlink == right.st_nlink
        && left.st_size == right.st_size
        && left.st_mtime == right.st_mtime
        && left.st_mtime_nsec == right.st_mtime_nsec
        && left.st_ctime == right.st_ctime
        && left.st_ctime_nsec == right.st_ctime_nsec
}

fn private_regular(info: &Stat) -> Result<()> {
    if FileType::from_raw_mode(info.st_mode) != FileType::RegularFile
        || info.st_uid != rustix::process::getuid().as_raw()
        || info.st_mode & 0o077 != 0
        || info.st_nlink != 1
    {
        return Err(Failure::unavailable("unsafe worker accounting file"));
    }
    Ok(())
}

fn private_directory(info: &Stat) -> Result<()> {
    if FileType::from_raw_mode(info.st_mode) != FileType::Directory
        || info.st_uid != rustix::process::getuid().as_raw()
        || info.st_mode & 0o077 != 0
    {
        return Err(Failure::unavailable("unsafe worker accounting directory"));
    }
    Ok(())
}

/// Without a readable clock the answer is no, which keeps the file refused.
fn written_before_this_boot(file: &File) -> bool {
    let Some(booted) = crate::control_clock::continuous_ns()
        .ok()
        .and_then(|uptime| SystemTime::now().checked_sub(Duration::from_nanos(uptime)))
    else {
        return false;
    };
    file.metadata()
        .and_then(|info| info.modified())
        .is_ok_and(|written| written < booted)
}

struct Lock {
    descriptor: OwnedFd,
    identity: Stat,
}

pub(super) struct Registry {
    root: PathBuf,
    descriptor: OwnedFd,
    identity: Stat,
    lock_timeout: Duration,
}

impl Registry {
    pub(super) fn open(lock_timeout: Duration) -> Result<Self> {
        Self::at(Self::root_path(), lock_timeout)
    }

    fn root_path() -> PathBuf {
        // Debug builds only: an integration test gives its own worker
        // processes a private registry, so live jobs of the same user (the
        // build running the test among them) cannot hold the CPU pool it
        // measures. Release builds always share the UID-wide registry.
        #[cfg(debug_assertions)]
        if let Some(root) =
            std::env::var_os(rch_common::testing::injection::RCH_DISK_SUPERVISOR_INJECT_REGISTRY)
        {
            return PathBuf::from(root);
        }
        PathBuf::from(format!(
            "/var/tmp/rch-build-disk-{}",
            rustix::process::getuid().as_raw()
        ))
    }

    fn at(root: PathBuf, lock_timeout: Duration) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt as _;
        match std::fs::DirBuilder::new().mode(0o700).create(&root) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        Self::existing(root, lock_timeout)?
            .ok_or_else(|| Failure::unavailable("worker accounting directory disappeared"))
    }

    fn existing(root: PathBuf, lock_timeout: Duration) -> Result<Option<Self>> {
        let named = match rustix::fs::statat(rustix::fs::CWD, &root, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(named) => named,
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        private_directory(&named)?;
        let descriptor = rustix::fs::open(
            &root,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        let identity = rustix::fs::fstat(&descriptor).map_err(io::Error::from)?;
        private_directory(&identity)?;
        if !same_inode(&named, &identity) {
            return Err(Failure::unavailable("worker accounting directory changed"));
        }
        let registry = Self {
            root,
            descriptor,
            identity,
            lock_timeout,
        };
        registry.check()?;
        Ok(Some(registry))
    }

    fn check(&self) -> Result<()> {
        let named = rustix::fs::statat(rustix::fs::CWD, &self.root, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(io::Error::from)?;
        let opened = rustix::fs::fstat(&self.descriptor).map_err(io::Error::from)?;
        private_directory(&named)?;
        private_directory(&opened)?;
        if !same_inode(&named, &self.identity) || !same_inode(&opened, &self.identity) {
            return Err(Failure::unavailable("worker accounting directory changed"));
        }
        Ok(())
    }

    fn named(&self, name: &str) -> Result<Option<Stat>> {
        match rustix::fs::statat(&self.descriptor, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(info) => Ok(Some(info)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(io::Error::from(error).into()),
        }
    }

    fn check_lock(&self, lock: &Lock) -> Result<()> {
        self.check()?;
        let named = self
            .named("lock")?
            .ok_or_else(|| Failure::unavailable("worker reservation lock disappeared"))?;
        let opened = rustix::fs::fstat(&lock.descriptor).map_err(io::Error::from)?;
        private_regular(&named)?;
        private_regular(&opened)?;
        if !same_inode(&named, &lock.identity) || !same_inode(&opened, &lock.identity) {
            return Err(Failure::unavailable("worker reservation lock changed"));
        }
        Ok(())
    }

    fn locked(&self, heartbeat: &mut impl FnMut() -> Result<()>) -> Result<Lock> {
        let deadline = Instant::now()
            .checked_add(self.lock_timeout)
            .ok_or_else(|| Failure::unavailable("worker reservation lock deadline overflow"))?;
        self.check()?;
        let open = || {
            rustix::fs::openat(
                &self.descriptor,
                "lock",
                FILE_FLAGS | OFlags::RDWR | OFlags::CREATE,
                Mode::from_raw_mode(0o600),
            )
        };
        let descriptor = match open() {
            // macOS says "not found" to one of two builds that create the file
            // at the same moment. The file is there after that.
            Err(Errno::NOENT) => open(),
            opened => opened,
        }
        .map_err(io::Error::from)?;
        let identity = rustix::fs::fstat(&descriptor).map_err(io::Error::from)?;
        private_regular(&identity)?;
        let lock = Lock {
            descriptor,
            identity,
        };
        loop {
            heartbeat()?;
            self.check_lock(&lock)?;
            if Instant::now() >= deadline {
                return Err(Failure::unavailable(BuildDiskBudget::LEDGER_LOCK_DEADLINE));
            }
            match rustix::fs::flock(&lock.descriptor, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => break,
                Err(Errno::AGAIN | Errno::ACCESS | Errno::INTR) => {}
                Err(error) => return Err(io::Error::from(error).into()),
            }
            std::thread::sleep(
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(25)),
            );
        }
        self.check_lock(&lock)?;
        if Instant::now() >= deadline {
            return Err(Failure::unavailable(BuildDiskBudget::LEDGER_LOCK_DEADLINE));
        }
        Ok(lock)
    }

    fn read(&self) -> Result<(Vec<Entry>, Option<Stat>)> {
        self.check()?;
        let Some(named) = self.named("ledger.json")? else {
            return Ok((Vec::new(), None));
        };
        private_regular(&named)?;
        let file = File::from(
            rustix::fs::openat(
                &self.descriptor,
                "ledger.json",
                FILE_FLAGS | OFlags::RDONLY,
                Mode::empty(),
            )
            .map_err(io::Error::from)?,
        );
        let before = rustix::fs::fstat(&file).map_err(io::Error::from)?;
        private_regular(&before)?;
        if !same_snapshot(&named, &before) {
            return Err(Failure::unavailable(
                "worker disk ledger changed while opening",
            ));
        }
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_LEDGER_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_LEDGER_BYTES {
            return Err(Failure::unavailable(
                "worker disk ledger exceeded size limit",
            ));
        }
        let after = rustix::fs::fstat(&file).map_err(io::Error::from)?;
        if !same_snapshot(&before, &after) {
            return Err(Failure::unavailable(
                "worker disk ledger changed during read",
            ));
        }
        self.check_ledger(Some(&before))?;
        let ledger: Ledger = match serde_json::from_slice(&bytes) {
            Ok(ledger) => ledger,
            Err(_) if written_before_this_boot(&file) => return Ok((Vec::new(), Some(before))),
            Err(_) => return Err(Failure::unavailable("invalid worker disk ledger")),
        };
        if ledger.version != 1 {
            return Err(Failure::unavailable("unrecognized worker disk ledger"));
        }
        if ledger.entries.len() > MAX_RESERVATIONS {
            return Err(Failure::unavailable("invalid worker disk ledger"));
        }
        let mut entries = ledger.entries;
        // Callers sample free space after this. The other way round, bytes
        // written in between would count as written and still look free.
        for entry in &mut entries {
            entry.validate()?;
            entry.written = self.written(entry);
        }
        Ok((entries, Some(before)))
    }

    fn check_ledger(&self, expected: Option<&Stat>) -> Result<()> {
        self.check()?;
        let named = self.named("ledger.json")?;
        if let Some(named) = &named {
            private_regular(named)?;
        }
        let same = match (expected, named.as_ref()) {
            (None, None) => true,
            (Some(expected), Some(named)) => same_snapshot(expected, named),
            _ => false,
        };
        if !same {
            return Err(Failure::unavailable(
                "worker disk ledger changed before publication",
            ));
        }
        Ok(())
    }

    fn publish(&self, records: Vec<Entry>, previous: Option<&Stat>, lock: &Lock) -> Result<()> {
        let bytes = serde_json::to_vec(&Ledger {
            version: 1,
            entries: records,
        })
        .map_err(|_| Failure::unavailable("cannot encode worker disk ledger"))?;
        if bytes.len() > MAX_LEDGER_BYTES {
            return Err(Failure::unavailable(
                "worker disk ledger exceeded size limit",
            ));
        }
        self.check_lock(lock)?;
        self.check_ledger(previous)?;
        let mut temporary = None;
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| Failure::unavailable("worker disk ledger staging clock unavailable"))?
            .as_nanos();
        for _ in 0..128 {
            let sequence = NEXT_TEMPORARY.fetch_add(1, Ordering::Relaxed);
            let name = format!(".disk-{}-{stamp}-{sequence}", std::process::id());
            match rustix::fs::openat(
                &self.descriptor,
                name.as_str(),
                FILE_FLAGS | OFlags::RDWR | OFlags::CREATE | OFlags::EXCL,
                Mode::from_raw_mode(0o600),
            ) {
                Ok(descriptor) => {
                    temporary = Some((name, File::from(descriptor)));
                    break;
                }
                Err(Errno::EXIST) => {}
                Err(error) => return Err(io::Error::from(error).into()),
            }
        }
        let (name, mut file) = temporary
            .ok_or_else(|| Failure::unavailable("cannot reserve worker disk ledger staging"))?;
        // Not synced: on a disk that stalls, that takes many seconds, under the
        // lock that every other build on this worker waits for.
        file.write_all(&bytes)?;
        let staged = rustix::fs::fstat(&file).map_err(io::Error::from)?;
        private_regular(&staged)?;
        self.check_lock(lock)?;
        self.check_ledger(previous)?;
        if !self
            .named(&name)?
            .is_some_and(|named| same_snapshot(&named, &staged))
        {
            return Err(Failure::unavailable("worker disk ledger staging changed"));
        }
        rustix::fs::renameat(
            &self.descriptor,
            name.as_str(),
            &self.descriptor,
            "ledger.json",
        )
        .map_err(io::Error::from)?;
        let published = rustix::fs::fstat(&file).map_err(io::Error::from)?;
        self.check_lock(lock)?;
        self.check_ledger(Some(&published))?;
        Ok(())
    }

    fn written(&self, entry: &Entry) -> Option<Written> {
        let descriptor = rustix::fs::openat(
            &self.descriptor,
            written_name(entry.group),
            FILE_FLAGS | OFlags::RDONLY,
            Mode::empty(),
        )
        .ok()?;
        let info = rustix::fs::fstat(&descriptor).ok()?;
        // The build may replace the file at any time, which leaves this one
        // without a name.
        if info.st_nlink != 0 {
            private_regular(&info).ok()?;
        }
        let mut bytes = Vec::new();
        File::from(descriptor)
            .take(MAX_WRITTEN_BYTES)
            .read_to_end(&mut bytes)
            .ok()?;
        let written: Written = serde_json::from_slice(&bytes).ok()?;
        let age = crate::control_clock::continuous_ns()
            .ok()?
            .checked_sub(written.counted_at_ns)?;
        (written.boot == entry.boot
            && written.group == entry.group
            && written.leader_start == entry.leader_start
            && entry.devices == [written.device]
            && Duration::from_nanos(age) <= MAX_WRITTEN_AGE)
            .then_some(written)
    }

    /// Replace this build's own record. Only its supervisor calls this.
    pub(super) fn publish_written(&self, written: &Written) -> Result<()> {
        let bytes = serde_json::to_vec(written)
            .map_err(|_| Failure::unavailable("cannot encode written output bytes"))?;
        self.check()?;
        let name = written_name(written.group);
        let staged = format!(".{name}");
        let descriptor = rustix::fs::openat(
            &self.descriptor,
            staged.as_str(),
            FILE_FLAGS | OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(io::Error::from)?;
        private_regular(&rustix::fs::fstat(&descriptor).map_err(io::Error::from)?)?;
        File::from(descriptor).write_all(&bytes)?;
        rustix::fs::renameat(&self.descriptor, staged, &self.descriptor, name)
            .map_err(io::Error::from)?;
        Ok(())
    }

    fn forget_written(&self, group: u64) {
        let name = written_name(group);
        let _ = rustix::fs::unlinkat(&self.descriptor, format!(".{name}"), AtFlags::empty());
        let _ = rustix::fs::unlinkat(&self.descriptor, name, AtFlags::empty());
    }

    pub(super) fn admit(
        &self,
        reservation: &Reservation,
        mut sample: impl FnMut() -> Result<Sample>,
        mut heartbeat: impl FnMut() -> Result<()>,
    ) -> Result<Admission> {
        self.admit_with(reservation, &mut sample, &mut heartbeat, process_snapshot)
    }

    fn admit_with<H: FnMut() -> Result<()>>(
        &self,
        reservation: &Reservation,
        sample: &mut impl FnMut() -> Result<Sample>,
        heartbeat: &mut H,
        mut census: impl FnMut(&mut H) -> Result<Snapshot>,
    ) -> Result<Admission> {
        let entry = Entry::from(reservation);
        entry.validate()?;
        let lock = self.locked(heartbeat)?;
        let (mut records, previous) = self.read()?;
        // Published together with this build's own entry, so nobody can take
        // the room in between. After a refusal it is still held.
        let mut held = BTreeSet::new();
        if let Some(hold) = &reservation.takes_over {
            for entry in records.extract_if(.., |entry| hold.is(entry)) {
                if entry.budget >= reservation.budget {
                    held.extend(entry.devices);
                }
            }
        }
        let mut retired = BTreeSet::new();
        let (mut free, mut sampled_at) = sample()?;
        verify_devices(&free, &reservation.devices)?;
        if records.len() >= MAX_RESERVATIONS || !fits(&records, reservation, &free) {
            retired.extend(records.iter().map(|entry| entry.group));
            retain_live(&mut records, &reservation.boot, &census(heartbeat)?);
            (free, sampled_at) = sample()?;
            verify_devices(&free, &reservation.devices)?;
        }
        if records.len() >= MAX_RESERVATIONS {
            return Err(Failure::unavailable("worker disk ledger reservation limit"));
        }
        if let Some(cpu) = cpu_admission(&records, reservation)
            && !cpu.fits()
        {
            return Err(cpu.failure());
        }
        let mut floors = Samples::new();
        for (&device, &available) in &free {
            let (floor, mut required) =
                required_on_device(&records, reservation, device, available);
            if held.contains(&device) {
                // This room was granted before the upload. Since then the space
                // has shrunk by the upload itself and by what others wrote and
                // have not counted yet. Refusing now would waste the upload, so
                // the others keep half here, as when a build is raised.
                let others = required - u128::from(floor) - u128::from(reservation.budget);
                required -= others / 2;
            }
            if u128::from(available) < required {
                return Err(Failure::new(
                    "admission",
                    available,
                    0,
                    "free space cannot cover active build reservations and protected floor",
                ));
            }
            floors.insert(device, floor);
        }
        records.push(entry);
        heartbeat()?;
        for entry in &records {
            retired.remove(&entry.group);
        }
        self.publish(records, previous.as_ref(), &lock)?;
        // Under the lock, so no new owner of the number can have written yet.
        for group in retired {
            self.forget_written(group);
        }
        Ok(Admission {
            free,
            floors,
            sampled_at,
        })
    }

    /// Whether the held room is still in the ledger. Its build takes it out.
    pub(super) fn holds(&self, hold: &Hold) -> Result<bool> {
        Ok(self.read()?.0.iter().any(|entry| hold.is(entry)))
    }

    /// Raise a running build's budget to `reservation.budget` in its own
    /// entry, if every device has room for it beside the floor and what the
    /// other live builds may still write (bd-vc7ab), or at least half of that.
    /// Few builds write half of their budget, and one that is refused here is
    /// lost (bd-xpan4.12). `counted` is what this build itself has just found
    /// to be its output. After an error the build has no claim to more than it
    /// had.
    ///
    /// Returns whether the raise uses room that others have reserved. Such a
    /// build has to stop before them if the space runs out.
    ///
    /// `proceed` is asked while waiting for the lock and before writing.
    pub(super) fn extend(
        &self,
        reservation: &Reservation,
        counted: Option<&Written>,
        mut sample: impl FnMut() -> Result<Sample>,
        mut proceed: impl FnMut() -> Result<()>,
    ) -> Result<bool> {
        self.extend_with(
            reservation,
            counted,
            &mut sample,
            &mut proceed,
            process_snapshot,
        )
    }

    fn extend_with<P: FnMut() -> Result<()>>(
        &self,
        reservation: &Reservation,
        counted: Option<&Written>,
        sample: &mut impl FnMut() -> Result<Sample>,
        proceed: &mut P,
        mut census: impl FnMut(&mut P) -> Result<Snapshot>,
    ) -> Result<bool> {
        let lock = self.locked(proceed)?;
        let (mut records, previous) = self.read()?;
        let build = Hold::from(reservation);
        let mut owned = false;
        for entry in records.iter_mut().filter(|entry| build.is(entry)) {
            entry.budget = reservation.budget;
            entry.validate()?;
            if let Some(counted) = counted {
                entry.written = Some(counted.clone());
            }
            owned = true;
        }
        if !owned {
            return Err(Failure::unavailable(
                "worker disk ledger has no reservation of this build",
            ));
        }
        let (mut free, _) = sample()?;
        verify_devices(&free, &reservation.devices)?;
        let mut borrows = false;
        if short_device(&records, &free, None).is_some() {
            // Dead entries hold nothing back. The next admission removes them.
            // Others wait for this lock, so look for them only if it matters.
            let mut live = records.clone();
            retain_live(&mut live, &reservation.boot, &census(proceed)?);
            (free, _) = sample()?;
            verify_devices(&free, &reservation.devices)?;
            borrows = short_device(&live, &free, None).is_some();
            if let Some(available) = short_device(&live, &free, Some(&build)) {
                return Err(Failure::new(
                    "admission",
                    available,
                    0,
                    "free space cannot cover a larger budget beside active builds and the floor",
                ));
            }
        }
        proceed()?;
        self.publish(records, previous.as_ref(), &lock)?;
        Ok(borrows)
    }
}

/// Free space on a device that cannot cover its floor and what the builds in
/// `records` may still write there. With `raised`, only half of what the
/// builds other than that one may still write.
fn short_device(records: &[Entry], free: &Samples, raised: Option<&Hold>) -> Option<u64> {
    free.iter()
        .find(|&(&device, &available)| {
            let (floor, reserved, _) = reserved_on_device(records, device, available);
            let held = raised.map_or(reserved, |build| {
                let own: Vec<_> = (records.iter())
                    .filter(|entry| build.is(entry))
                    .cloned()
                    .collect();
                let (_, own, _) = reserved_on_device(&own, device, available);
                own + reserved.saturating_sub(own).div_ceil(2)
            });
            u128::from(available) < u128::from(floor) + held
        })
        .map(|(_, &available)| available)
}

fn written_name(group: u64) -> String {
    format!("written-{group}")
}

/// What every dispatcher's live builds hold in one ledger snapshot.
#[derive(Debug, Default)]
pub(crate) struct BuildReservations {
    pub disk: Vec<BuildDiskReservation>,
    /// Absent only when this worker cannot read its own CPU count.
    pub cpu: Option<BuildCpuReservation>,
    /// Absent only when this worker cannot read its own RAM.
    pub memory: Option<BuildMemoryReservation>,
    /// The target pools that clean-overlay builds use, each once.
    pub overlay_pools: Vec<String>,
    /// Set if the staging root has free space of its own.
    pub separate_staging: Option<SeparateStagingDisk>,
    /// The shared Cargo cache's filesystem, if builds put nothing else there.
    pub cargo_cache: Option<BuildDiskReservation>,
}

/// Where builds put their files on this worker.
#[derive(Debug, Default)]
pub(crate) struct BuildRoots {
    pub projects: Vec<PathBuf>,
    pub staging: Option<PathBuf>,
    /// The folder of the shared Cargo cache. Isolated builds with a configured
    /// staging root keep theirs under that root instead.
    pub cargo_cache: Option<PathBuf>,
}

/// Where a folder's free space comes from, as far as that is known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Space {
    /// This host's drives, which can all share one pool.
    Drive,
    /// Another host.
    Share,
    /// This host's memory. A page that is swapped out goes to swap space that
    /// was set aside before.
    Memory,
}

impl Space {
    fn of(path: &Path) -> Self {
        if crate::cache::on_network(path) {
            Self::Share
        } else if crate::cache::on_tmpfs(path) {
            Self::Memory
        } else {
            Self::Drive
        }
    }
}

impl BuildRoots {
    /// The staging root, if filling it takes nothing from a project root and
    /// the other way round. Different device numbers do not show that: ZFS
    /// datasets, Btrfs subvolumes and APFS volumes have their own and share
    /// one pool. Only a share and a tmpfs are known to take nothing from a
    /// drive, and two of a kind can be the same one.
    fn separate_staging(&self, space: impl Fn(&Path) -> Space) -> Option<&PathBuf> {
        self.staging.as_ref().filter(|staging| {
            let own = space(staging);
            own != Space::Drive
                && !self.projects.is_empty()
                && !self.projects.iter().any(|root| space(root) == own)
        })
    }
}

/// Advisory only. Never create a registry, contend with an admission lock,
/// or publish the census. The supervisor still admits under its own lock.
pub(crate) fn probe_build_reservations(roots: &BuildRoots) -> Result<BuildReservations> {
    probe_at(
        Registry::root_path(),
        roots,
        Space::of,
        // The same figures admission uses. Without them, report disk alone.
        (build_slots().ok(), memory_capacity()),
        Instant::now() + Duration::from_millis(250),
    )
}

fn probe_at(
    root: PathBuf,
    roots: &BuildRoots,
    space: impl Fn(&Path) -> Space,
    (cpu_capacity, memory_capacity): (Option<u32>, Option<u64>),
    deadline: Instant,
) -> Result<BuildReservations> {
    let separate = roots.separate_staging(space);
    let cpu = |entries: &[Entry]| {
        cpu_capacity.map(|capacity| {
            let (capacity_slots, reserved_slots) = cpu_charges(entries, capacity);
            BuildCpuReservation {
                capacity_slots,
                reserved_slots,
            }
        })
    };
    let memory = |entries: &[Entry]| {
        memory_capacity.map(|capacity_bytes| BuildMemoryReservation {
            capacity_bytes,
            reserved_bytes: reserved_memory(entries),
        })
    };
    let shared: Vec<_> = (roots.projects.iter())
        .chain(roots.staging.as_ref().filter(|_| separate.is_none()))
        .cloned()
        .collect();
    let cargo_cache = |entries: &[Entry]| {
        (roots.cargo_cache.as_ref())
            .map(|cache| cargo_cache_row(cache, &shared, entries))
            .transpose()
            .map(Option::flatten)
    };
    let idle = || {
        Ok(BuildReservations {
            cpu: cpu(&[]),
            memory: memory(&[]),
            separate_staging: separate.map(|_| SeparateStagingDisk::default()),
            cargo_cache: cargo_cache(&[])?,
            ..Default::default()
        })
    };
    let Some(registry) = Registry::existing(root, Duration::ZERO)? else {
        return idle();
    };
    let (mut entries, previous) = registry.read()?;
    if entries.is_empty() {
        return idle();
    }
    let mut heartbeat = || {
        if Instant::now() >= deadline {
            return Err(Failure::unavailable("worker disk ledger probe deadline"));
        }
        Ok(())
    };
    heartbeat()?;
    let boot = boot_identity()?;
    retain_live(&mut entries, &boot, &process_snapshot(&mut heartbeat)?);
    heartbeat()?;
    let mut disk = Vec::new();
    let mut separate_staging = None;
    if let Some(staging) = separate {
        let free = super::scan::filesystem_sample(std::slice::from_ref(staging))?;
        disk = reservation_rows(&entries, free);
        separate_staging = Some(SeparateStagingDisk {
            reservation_row: (!disk.is_empty()).then_some(0),
        });
    }
    let free = super::scan::filesystem_sample(&shared)?;
    disk.extend(reservation_rows(&entries, free));
    let cargo_cache = cargo_cache(&entries)?;
    // Admission atomically replaces the ledger. Discard an observation that
    // raced a writer rather than combining two different snapshots.
    registry.check_ledger(previous.as_ref())?;
    heartbeat()?;
    Ok(BuildReservations {
        cpu: cpu(&entries),
        memory: memory(&entries),
        disk,
        separate_staging,
        cargo_cache,
        overlay_pools: (entries.into_iter())
            .filter_map(|entry| entry.overlay_pool)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    })
}

/// The filesystem of `cache`, unless it is one that every build is judged on
/// already. Admission charges each build that uses the cache its whole budget
/// there too, so this is reported even while nothing is reserved on it.
fn cargo_cache_row(
    cache: &PathBuf,
    shared: &[PathBuf],
    entries: &[Entry],
) -> Result<Option<BuildDiskReservation>> {
    let builds = super::scan::filesystem_sample(shared)?;
    let own = super::scan::filesystem_sample(std::slice::from_ref(cache))?;
    Ok(own
        .into_iter()
        .find(|(device, _)| !builds.contains_key(device))
        .map(|(device, free)| reservation_row(entries, device, free)))
}

fn reservation_rows(entries: &[Entry], free: Samples) -> Vec<BuildDiskReservation> {
    free.into_iter()
        .map(|(device, free_bytes)| reservation_row(entries, device, free_bytes))
        .filter(|row| row.reserved_bytes > 0 || row.written_bytes > 0)
        .collect()
}

fn reservation_row(entries: &[Entry], device: u64, free_bytes: u64) -> BuildDiskReservation {
    let (floor_bytes, reserved, written) = reserved_on_device(entries, device, free_bytes);
    BuildDiskReservation {
        free_bytes,
        reserved_bytes: u64::try_from(reserved).unwrap_or(u64::MAX),
        floor_bytes,
        written_bytes: u64::try_from(written).unwrap_or(u64::MAX),
    }
}

fn verify_devices(samples: &Samples, devices: &BTreeSet<u64>) -> Result<()> {
    if samples.keys().copied().collect::<BTreeSet<_>>() != *devices {
        return Err(Failure::unavailable("filesystem changed before admission"));
    }
    Ok(())
}

fn retain_live(records: &mut Vec<Entry>, boot: &str, snapshot: &Snapshot) {
    let groups = snapshot
        .values()
        .filter(|record| record.is_alive())
        .map(|record| u64::from(record.group))
        .collect();
    records.retain(|entry| entry.alive(boot, &groups));
}

/// The largest floor, what live builds may still write, and what they have
/// written of their budgets, with `free` bytes left on the device.
fn reserved_on_device(records: &[Entry], device: u64, free: u64) -> (u64, u128, u128) {
    let mut floor = 0;
    let mut budgets = 0;
    let mut written = 0;
    let mut free_before = 0;
    let mut free_with_written = u64::MAX;
    for entry in records
        .iter()
        .filter(|entry| entry.devices.contains(&device))
    {
        floor = floor.max(entry.floor);
        budgets += u128::from(entry.budget);
        if let Some(record) = &entry.written {
            written += u128::from(record.bytes.min(entry.budget));
            free_before = free_before.max(record.free_at_admission);
            free_with_written = free_with_written.min(record.free_at_count);
        }
    }
    // Files can have been deleted after the count. That gives the device space
    // back, and what it got back could be all theirs.
    let written = written.saturating_sub(u128::from(free.saturating_sub(free_with_written)));
    // Other programs' writes can hide that. But all of these builds together
    // cannot have used more than the device has lost since the first of them
    // started. Hard links, clones and compressed files never took their size.
    let written = written.min(u128::from(free_before.saturating_sub(free)));
    (floor, budgets - written, written)
}

fn required_on_device(
    records: &[Entry],
    reservation: &Reservation,
    device: u64,
    free: u64,
) -> (u64, u128) {
    let (floor, reserved, _) = reserved_on_device(records, device, free);
    let floor = floor.max(reservation.floor);
    (
        floor,
        u128::from(floor) + reserved + u128::from(reservation.budget),
    )
}

fn fits(records: &[Entry], reservation: &Reservation, free: &Samples) -> bool {
    cpu_admission(records, reservation).is_none_or(CpuRefusal::fits)
        && free.iter().all(|(&device, &available)| {
            u128::from(available) >= required_on_device(records, reservation, device, available).1
        })
}

/// CPU slots charged to a live ledger entry without CPU fields, capped at the
/// pool. Such entries come from 2.1.36/2.1.37 dispatchers, whose legacy disk
/// monitor writes this same per-UID ledger but predates CPU admission
/// (`v2.1.37:rch-common/build_disk_monitor.py:454-548`; 4a664536, first in
/// v2.1.38).
///
/// Those clients' default `compilation.remote_build_jobs = "auto"`
/// (`v2.1.37:rch-common/src/types.rs:3088-3096`) exports
/// `CARGO_BUILD_JOBS = clamp(MemTotal_GiB / 8, 2, min(nproc, 8))`, capped by
/// `REMOTE_BUILD_JOBS_AUTO_MAX = 8` (`v2.1.37:rch/src/transfer.rs:1871`,
/// `:1893-1921`; identical in v2.1.36). Eight is a default, not a bound. The
/// fragment yields to a `CARGO_BUILD_JOBS` already in the worker session
/// (`/etc/environment`) or the command, to `-j`, and to a project's
/// `[build] jobs`. `off` or a fixed count above eight lifts it, and it exports
/// nothing when the worker's cores or memory cannot be read. The worker sees
/// none of that in an old entry.
///
/// Charging the whole pool covered those cases, but one live old build then
/// refused every new build on its worker (exit 120 for upgraded dispatchers
/// throughout a mixed-version roll). Eight charges an old build like the
/// largest default build, the same ceiling current clients apply to their own
/// `auto` builds. An old build that overrides it can still oversubscribe its
/// worker, as every build could under 2.1.37, which had no CPU admission. The
/// charge does nothing once no old dispatcher remains.
const LEGACY_CPU_SLOTS: u32 = 8;

fn cpu_admission(records: &[Entry], reservation: &Reservation) -> Option<CpuRefusal> {
    let cpu = reservation.cpu.filter(|cpu| cpu.required)?;
    let (capacity_slots, reserved_slots) = cpu_charges(records, cpu.capacity);
    Some(CpuRefusal {
        requested_slots: cpu.slots,
        capacity_slots,
        reserved_slots,
        memory: memory_shortage(records, reservation),
    })
}

/// What is missing if the known needs of the live builds and of this one exceed
/// the RAM. Beside builds without a known need, or alone, a build is never
/// refused: it may need more than any machine has, and still get through with
/// swap or with fewer compilers at once.
fn memory_shortage(records: &[Entry], reservation: &Reservation) -> Option<MemoryRefusal> {
    let memory = reservation.memory.filter(|memory| memory.need.required)?;
    let refusal = MemoryRefusal {
        requested_bytes: memory.need.bytes.get(),
        capacity_bytes: memory.capacity?,
        reserved_bytes: reserved_memory(records),
    };
    let together = refusal
        .reserved_bytes
        .saturating_add(refusal.requested_bytes);
    (refusal.reserved_bytes > 0 && together > refusal.capacity_bytes).then_some(refusal)
}

fn reserved_memory(records: &[Entry]) -> u64 {
    (records.iter())
        .filter_map(|entry| entry.memory_bytes)
        .fold(0, u64::saturating_add)
}

/// The slot capacity live entries leave binding on a worker that now observes
/// `capacity`, and the slots charged to them. Admission and the capability
/// report share this, so a dispatcher sees the numbers it would be refused by.
fn cpu_charges(records: &[Entry], capacity: u32) -> (u32, u64) {
    // A lower worker observation remains binding while its owners live. Disk
    // devices are deliberately irrelevant: different staging volumes share CPUs.
    let capacity = records
        .iter()
        .filter_map(|entry| entry.cpu_capacity)
        .fold(capacity, u32::min);
    // Legacy owners have unknown concurrency, not zero concurrency: charge the
    // old default ceiling, never more than the pool. Only the existing complete
    // process census may prove they no longer count.
    let legacy = LEGACY_CPU_SLOTS.min(capacity);
    let reserved = records
        .iter()
        .map(|entry| u64::from(entry.cpu_slots.unwrap_or(legacy)))
        .sum();
    (capacity, reserved)
}

pub(super) fn boot_identity() -> Result<String> {
    rch_common::process_identity::current_process_identity()
        .filter(|identity| identity.is_valid() && canonical_boot(&identity.boot_id))
        .map(|identity| identity.boot_id)
        .ok_or_else(|| Failure::unavailable("unverified worker process namespace or boot identity"))
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_process(data: &str, expected_pid: u32) -> Result<ProcessRecord> {
    let invalid = || Failure::unavailable("incomplete kernel process record");
    let (prefix, tail) = data.rsplit_once(") ").ok_or_else(invalid)?;
    let (pid, _) = prefix.split_once(" (").ok_or_else(invalid)?;
    if pid.parse::<u32>().ok() != Some(expected_pid) || expected_pid == 0 {
        return Err(invalid());
    }
    let fields: Vec<_> = tail.split_whitespace().collect();
    if fields.len() < 20 {
        return Err(invalid());
    }
    let state = match fields[0] {
        "R" | "S" | "D" | "T" | "t" | "K" | "W" | "P" | "I" | "Z" | "X" | "x" => {
            fields[0].as_bytes()[0] as char
        }
        _ => return Err(invalid()),
    };
    let parent = fields[1].parse::<u32>().map_err(|_| invalid())?;
    let group = fields[2].parse::<u32>().map_err(|_| invalid())?;
    let start = fields[19].parse::<u64>().map_err(|_| invalid())?;
    Ok(ProcessRecord {
        pid: expected_pid,
        parent,
        group,
        state,
        start: Some(start.to_string()),
    })
}

#[cfg(target_os = "linux")]
fn process_disappeared(error: &Failure) -> bool {
    // The shared failure type deliberately preserves its source-independent
    // reason. Handle disappearing procfs records before converting io errors.
    error.reason == "process_absent"
}

#[cfg(target_os = "linux")]
fn read_process(path: &Path, pid: u32) -> Result<ProcessRecord> {
    read_process_from(path, pid, || File::open(path))
}

/// Bytes of a rejected record shown in the failure detail.
#[cfg(target_os = "linux")]
const REJECTED_RECORD_PREVIEW_BYTES: usize = 96;

/// Reads and parses one procfs stat record, reading it once more if the first
/// copy is rejected.
///
/// Busy root workers have rejected a record twice (bd-3cgr2: vmi1149989 at
/// admission, vmi1153651 during a running build), although every record
/// scanned afterwards parsed. A process that is gone by the second read is
/// ordinary census churn, and a record that parses on the second read is as
/// current as any other read in a census that is not atomic. A second
/// rejection still fails closed and names the path and the record's first
/// bytes, so the next occurrence identifies its source.
#[cfg(target_os = "linux")]
fn read_process_from<R: io::Read>(
    path: &Path,
    pid: u32,
    mut open: impl FnMut() -> io::Result<R>,
) -> Result<ProcessRecord> {
    // Opening a retained /proc descriptor may return ESRCH from read after
    // exit, not only ENOENT from open. Both are normal census churn.
    let mut read = || match open() {
        Ok(file) => read_record_bytes(file),
        Err(error) if disappeared_io(&error) => Err(process_absent()),
        Err(error) => Err(error.into()),
    };
    if let Ok(record) = parse_record_bytes(&read()?, pid) {
        return Ok(record);
    }
    let bytes = read()?;
    parse_record_bytes(&bytes, pid).map_err(|rejected| {
        let shown = &bytes[..bytes.len().min(REJECTED_RECORD_PREVIEW_BYTES)];
        Failure::unavailable(format!(
            "{} at {} on two reads ({} bytes: \"{}\")",
            rejected.detail,
            path.display(),
            bytes.len(),
            String::from_utf8_lossy(shown).escape_debug(),
        ))
    })
}

#[cfg(target_os = "linux")]
fn process_absent() -> Failure {
    Failure::new("process_absent", 0, 0, "process exited")
}

#[cfg(target_os = "linux")]
fn read_record_bytes(reader: impl io::Read) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    match reader
        .take(MAX_PROCESS_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
    {
        Ok(_) => Ok(bytes),
        Err(error) if disappeared_io(&error) => Err(process_absent()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(target_os = "linux")]
fn parse_record_bytes(bytes: &[u8], pid: u32) -> Result<ProcessRecord> {
    if bytes.len() as u64 > MAX_PROCESS_RECORD_BYTES {
        return Err(Failure::unavailable("oversized kernel process record"));
    }
    parse_linux_process(
        std::str::from_utf8(bytes)
            .map_err(|_| Failure::unavailable("invalid kernel process record"))?,
        pid,
    )
}

#[cfg(target_os = "linux")]
fn disappeared_io(error: &io::Error) -> bool {
    error.kind() == io::ErrorKind::NotFound
        || error.raw_os_error() == Some(Errno::SRCH.raw_os_error())
}

#[cfg(target_os = "linux")]
pub(super) fn process_snapshot(heartbeat: &mut impl FnMut() -> Result<()>) -> Result<Snapshot> {
    boot_identity()?;
    let mut result = Snapshot::new();
    for entry in std::fs::read_dir("/proc")? {
        heartbeat()?;
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let record = match read_process(&entry.path().join("stat"), pid) {
            Ok(record) => record,
            Err(error) if process_disappeared(&error) => continue,
            Err(error) => return Err(error),
        };
        let zombie = !record.is_alive();
        result.insert(record.pid, record);
        if zombie {
            // The main thread can be a zombie while sibling threads still
            // write. Never infer group death from the leader's state alone.
            let tasks = match std::fs::read_dir(entry.path().join("task")) {
                Ok(tasks) => tasks,
                Err(error) if disappeared_io(&error) => continue,
                Err(error) => return Err(error.into()),
            };
            for task in tasks {
                heartbeat()?;
                let task = task?;
                let Some(tid) = task
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok())
                else {
                    return Err(Failure::unavailable("invalid kernel task census"));
                };
                match read_process(&task.path().join("stat"), tid) {
                    Ok(thread) => {
                        result.insert(thread.pid, thread);
                    }
                    Err(error) if process_disappeared(&error) => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    if !result.contains_key(&std::process::id()) {
        return Err(Failure::unavailable("process census omitted supervisor"));
    }
    Ok(result)
}

/// The most memory that a build held at one time, and the most that one of its
/// processes did (bd-4uo9p). The first is what the ledger reserves for the next
/// build of this command. The second tells the daemon which machines are too
/// small: a build uses fewer compilers at once where it gets fewer cores, but
/// its largest crate needs the same everywhere.
///
/// Both are measured on a thread of its own, which ends with the process: a
/// machine that runs out of memory may delay it, never the supervisor.
#[derive(Clone, Default)]
pub(super) struct BuildMemory(std::sync::Arc<[AtomicU64; 2]>);

impl BuildMemory {
    /// Only Linux says how much of a process is swapped out.
    pub(super) fn watch(group: u32) -> Self {
        let peak = Self::default();
        #[cfg(target_os = "linux")]
        {
            const INTERVAL: Duration = Duration::from_secs(2);
            const MAX_INTERVAL: Duration = Duration::from_secs(60);
            let seen = peak.clone();
            // Without this thread the build runs as it did before.
            let _ = std::thread::Builder::new()
                .name("rch-build-memory".into())
                .spawn(move || {
                    let mut rest = INTERVAL;
                    loop {
                        std::thread::sleep(rest);
                        let began = Instant::now();
                        if let Ok(processes) = process_snapshot(&mut || Ok(())) {
                            let held: Vec<_> = (processes.values())
                                .filter(|one| one.group == group)
                                .filter_map(|one| {
                                    let status = format!("/proc/{}/status", one.pid);
                                    private_memory(&std::fs::read_to_string(status).ok()?)
                                })
                                .collect();
                            let largest = held.iter().copied().max().unwrap_or(0);
                            let together = held.into_iter().fold(0, u64::saturating_add);
                            for (peak, now) in seen.0.iter().zip([together, largest]) {
                                peak.fetch_max(now, Ordering::Relaxed);
                            }
                        }
                        rest = (began.elapsed())
                            .saturating_mul(super::unix::WALK_REST_FACTOR)
                            .clamp(INTERVAL, MAX_INTERVAL);
                    }
                });
        }
        #[cfg(not(target_os = "linux"))]
        let _ = group;
        peak
    }

    /// All processes together, and the largest. `None` if the build ended before
    /// the first measurement.
    pub(super) fn peaks(&self) -> Option<(u64, u64)> {
        let [together, largest] = &*self.0;
        let together = together.load(Ordering::Relaxed);
        (together > 0).then(|| (together, largest.load(Ordering::Relaxed)))
    }
}

/// The bytes of a `/proc/<pid>/status` that belong to the process itself, in
/// RAM or swapped out. Pages of files do not count, because the kernel drops
/// them when it needs room.
#[cfg(target_os = "linux")]
fn private_memory(status: &str) -> Option<u64> {
    let kib = |name: &str| {
        let value = status.lines().find_map(|line| line.strip_prefix(name))?;
        value.split_whitespace().next()?.parse::<u64>().ok()
    };
    let held = kib("RssAnon:")?.saturating_add(kib("VmSwap:").unwrap_or(0));
    Some(held.saturating_mul(1024))
}

#[cfg(target_os = "macos")]
pub(super) fn process_snapshot(heartbeat: &mut impl FnMut() -> Result<()>) -> Result<Snapshot> {
    use std::process::{Command, Stdio};
    const MAX_CENSUS_BYTES: usize = 16 * 1024 * 1024;
    boot_identity()?;
    let deadline = Instant::now() + rch_common::timing::scale_duration(Duration::from_secs(1));
    let mut child = Command::new("/bin/ps")
        .args(["-axo", "pid=,ppid=,pgid=,stat="])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let result = (|| {
        let mut pipe = child
            .stdout
            .take()
            .ok_or_else(|| Failure::unavailable("process census pipe unavailable"))?;
        let flags = rustix::fs::fcntl_getfl(&pipe).map_err(io::Error::from)?;
        rustix::fs::fcntl_setfl(&pipe, flags | OFlags::NONBLOCK).map_err(io::Error::from)?;
        let mut bytes = Vec::new();
        let mut eof = false;
        let mut status = None;
        while !eof || status.is_none() {
            heartbeat()?;
            if Instant::now() >= deadline {
                return Err(Failure::unavailable("process census deadline"));
            }
            let mut block = [0; 8192];
            match pipe.read(&mut block) {
                Ok(0) => eof = true,
                Ok(count) => {
                    if bytes.len() + count > MAX_CENSUS_BYTES {
                        return Err(Failure::unavailable("process census exceeded size limit"));
                    }
                    bytes.extend_from_slice(&block[..count]);
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(error) => return Err(error.into()),
            }
            if status.is_none() {
                status = child.try_wait()?;
            }
            if !eof || status.is_none() {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        if !status.is_some_and(|status| status.success()) {
            return Err(Failure::unavailable("process census failed"));
        }
        let output = std::str::from_utf8(&bytes)
            .map_err(|_| Failure::unavailable("invalid process census"))?;
        let mut result = Snapshot::new();
        for line in output.lines() {
            heartbeat()?;
            let (pid, parent, group, state) = parse_darwin_census_line(line)?;
            if result.contains_key(&pid) {
                return Err(Failure::unavailable("invalid process census"));
            }
            // This exact probe has already exited and been reaped. Its own
            // ps entry cannot count as an outstanding workload descendant.
            if pid != child.id() {
                result.insert(
                    pid,
                    ProcessRecord {
                        pid,
                        parent,
                        group,
                        state,
                        start: None,
                    },
                );
            }
        }
        if !result.contains_key(&std::process::id()) {
            return Err(Failure::unavailable("process census omitted supervisor"));
        }
        Ok(result)
    })();
    if result.is_err() {
        let _ = child.kill();
        // try_wait never blocks a stalled kernel read. The owning guardian
        // still settles this group when observation fails.
        let _ = child.try_wait();
    }
    result
}

/// Parse one Darwin `/bin/ps -axo pid=,ppid=,pgid=,stat=` line into
/// `(pid, ppid, pgid, state)`.
///
/// macOS prints `?` as the first state character when a process has no thread
/// state to report: one that is still forking, or one that has started exiting
/// (`?E`). Such a line is valid census input, not corruption. Its record stays
/// alive (`ProcessRecord::is_alive`), so a `?` process inside a build group
/// still holds that group open (bd-73pj1). Malformed lines still fail closed.
#[cfg(any(target_os = "macos", test))]
fn parse_darwin_census_line(line: &str) -> Result<(u32, u32, u32, char)> {
    let fields: Vec<_> = line.split_whitespace().collect();
    if fields.len() != 4 {
        return Err(Failure::unavailable("invalid process census"));
    }
    let number = |index: usize| {
        fields[index]
            .parse::<u32>()
            .map_err(|_| Failure::unavailable("invalid process census"))
    };
    let pid = number(0)?;
    let parent = number(1)?;
    let group = number(2)?;
    let state = fields[3]
        .chars()
        .next()
        .filter(|state| "RSDTIUZE?".contains(*state))
        .ok_or_else(|| Failure::unavailable("invalid process census"))?;
    if pid == 0 {
        return Err(Failure::unavailable("invalid process census"));
    }
    Ok((pid, parent, group, state))
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub(super) fn process_snapshot(_heartbeat: &mut impl FnMut() -> Result<()>) -> Result<Snapshot> {
    Err(Failure::unavailable("process census is unavailable"))
}

pub(super) fn leader_start(group: u32, snapshot: &Snapshot, boot: &str) -> Result<String> {
    let record = snapshot
        .get(&group)
        .filter(|record| record.is_alive() && record.group == group)
        .ok_or_else(|| Failure::new("interrupted", 0, 0, "build group leader disappeared"))?;
    #[cfg(target_os = "linux")]
    {
        let _ = boot;
        record
            .start
            .clone()
            .ok_or_else(|| Failure::unavailable("missing build group birth"))
    }
    #[cfg(target_os = "macos")]
    {
        let _ = record;
        darwin_leader_start(group, boot)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (record, boot);
        Err(Failure::unavailable("unsupported worker process platform"))
    }
}

#[cfg(target_os = "macos")]
fn darwin_leader_start(group: u32, boot: &str) -> Result<String> {
    let witness = rch_common::process_identity::remote_process_witness(group)
        .ok_or_else(|| Failure::unavailable("unverified Darwin group identity"))?;
    let fields: Vec<_> = witness.split_whitespace().collect();
    if fields.len() != 3 || fields[0] != boot || fields[2].parse::<u32>().ok() != Some(group) {
        return Err(Failure::unavailable("unverified Darwin group identity"));
    }
    Ok(fields[1].to_owned())
}

pub(super) fn check_owner(group: u32, boot: &str, start: &str, parent: u32) -> Result<()> {
    if rustix::process::getppid().map(|pid| pid.as_raw_nonzero().get() as u32) != Some(parent) {
        return Err(Failure::new(
            "interrupted",
            0,
            0,
            "disk guardian disappeared",
        ));
    }
    #[cfg(target_os = "linux")]
    let observed = {
        let _ = boot;
        let path = PathBuf::from(format!("/proc/{group}/stat"));
        let record = match read_process(&path, group) {
            Ok(record) => record,
            Err(error) if process_disappeared(&error) => {
                return Err(Failure::new(
                    "interrupted",
                    0,
                    0,
                    "build group leader disappeared",
                ));
            }
            Err(error) => return Err(error),
        };
        leader_start(group, &BTreeMap::from([(group, record)]), boot)?
    };
    #[cfg(target_os = "macos")]
    let observed = darwin_leader_start(group, boot)?;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let observed = leader_start(group, &process_snapshot(&mut || Ok(()))?, boot)?;
    if observed != start {
        return Err(Failure::new(
            "interrupted",
            0,
            0,
            "build group leader changed",
        ));
    }
    Ok(())
}

/// Launcher scaffolding roots: live build-group members that were already
/// direct children of a control other than the supervisor when the guardian
/// started, so before any workload existed (bd-jp071). The scoped launch's
/// lifecycle watchdog is one: a sibling of the guardian, started by the
/// launcher shell and armed until the outer supervisor proves cleanup.
pub(super) fn scaffolding_roots(
    snapshot: &Snapshot,
    group: u32,
    supervisor: u32,
    controls: &BTreeSet<u32>,
) -> Snapshot {
    snapshot
        .values()
        .filter(|record| {
            record.group == group
                && record.is_alive()
                && !controls.contains(&record.pid)
                && record.parent != supervisor
                && controls.contains(&record.parent)
        })
        .map(|record| (record.pid, record.clone()))
        .collect()
}

/// Whether `record` is, or descends from, a scaffolding root that keeps its
/// recorded parent and birth, without passing through the supervisor (the
/// workload's parent) or leaving the build group. Anything the workload
/// spawned, an orphan reparented outside the group, and a later child of a
/// control are never scaffolding, so they remain background writers.
pub(super) fn is_launcher_scaffolding(
    record: &ProcessRecord,
    snapshot: &Snapshot,
    roots: &Snapshot,
    group: u32,
    supervisor: u32,
) -> bool {
    let mut current = record;
    let mut seen = BTreeSet::new();
    loop {
        if current.group != group || current.pid == supervisor || !seen.insert(current.pid) {
            return false;
        }
        if let Some(root) = roots.get(&current.pid) {
            return root.parent == current.parent && root.start == current.start;
        }
        let Some(parent) = snapshot.get(&current.parent) else {
            return false;
        };
        current = parent;
    }
}

pub(super) fn kill_descendant(record: &ProcessRecord, group: u32) -> Result<()> {
    if group <= 1 || rustix::process::getpgrp().as_raw_nonzero().get() as u32 != group {
        return Err(Failure::unavailable("lost own build process group"));
    }
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{Pid, PidfdFlags, Signal};
        let pid = i32::try_from(record.pid)
            .ok()
            .filter(|pid| *pid > 1)
            .and_then(Pid::from_raw)
            .ok_or_else(|| Failure::unavailable("invalid background writer identity"))?;
        let descriptor = match rustix::process::pidfd_open(pid, PidfdFlags::empty()) {
            Ok(descriptor) => descriptor,
            Err(Errno::SRCH) => return Ok(()),
            Err(error) => return Err(io::Error::from(error).into()),
        };
        let current = match read_process(
            &PathBuf::from(format!("/proc/{}/stat", record.pid)),
            record.pid,
        ) {
            Ok(current) => current,
            Err(error) if process_disappeared(&error) => return Ok(()),
            Err(error) => return Err(error),
        };
        if current.group != group || current.start != record.start || !current.is_alive() {
            return Ok(());
        }
        match rustix::process::pidfd_send_signal(&descriptor, Signal::KILL) {
            Ok(()) | Err(Errno::SRCH) => Ok(()),
            Err(error) => Err(io::Error::from(error).into()),
        }
    }
    #[cfg(target_os = "macos")]
    {
        use rustix::process::{Pid, Signal};
        let pid = i32::try_from(record.pid)
            .ok()
            .filter(|pid| *pid > 1)
            .and_then(Pid::from_raw)
            .ok_or_else(|| Failure::unavailable("invalid background writer identity"))?;
        // macOS has no pidfd. The witness reads the birth time on both sides
        // of the group, right before the signal. Hitting another process would
        // take this one exiting and its PID coming round again in between.
        // Without a witness it has exited or is changing: signal nothing. The
        // caller takes another census and gives up at its own deadline.
        let member = rch_common::process_identity::remote_process_witness(record.pid)
            .and_then(|witness| witness.rsplit(' ').next()?.parse::<u32>().ok());
        if member != Some(group) {
            return Ok(());
        }
        match rustix::process::kill_process(pid, Signal::KILL) {
            Ok(()) | Err(Errno::SRCH) => Ok(()),
            Err(error) => Err(io::Error::from(error).into()),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = record;
        Err(Failure::unavailable(
            "background writer cleanup requires whole-group cancellation",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    const BOOT: &str = "01234567-89ab-cdef-0123-456789abcdef";
    const OTHER_BOOT: &str = "fedcba98-7654-3210-fedc-ba9876543210";
    const GIB: u64 = 1 << 30;

    struct Fixture {
        root: PathBuf,
        registry: Registry,
    }

    impl Fixture {
        fn new() -> Self {
            let root = tempfile::Builder::new()
                .prefix("rch-native-disk-ledger-")
                .tempdir()
                .unwrap()
                .keep();
            // Creating the lock file counts too, and so does another thread's
            // sync: on a stalled disk that took more than 30 seconds.
            let registry = Registry::at(root.join("registry"), Duration::from_secs(300)).unwrap();
            Self { root, registry }
        }

        fn write_entries(&self, entries: Vec<Entry>) -> Vec<u8> {
            let bytes = serde_json::to_vec(&Ledger {
                version: 1,
                entries,
            })
            .unwrap();
            self.write_bytes(&bytes);
            bytes
        }

        fn write_bytes(&self, bytes: &[u8]) {
            let path = self.registry.root.join("ledger.json");
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        fn bytes(&self) -> Vec<u8> {
            fs::read(self.registry.root.join("ledger.json")).unwrap()
        }
    }

    fn request(budget: u64, floor: u64, devices: &[u64]) -> Reservation {
        Reservation {
            boot: BOOT.into(),
            group: 500,
            leader_start: "new-owner".into(),
            devices: devices.iter().copied().collect(),
            budget,
            floor,
            cpu: None,
            memory: None,
            takes_over: None,
            overlay_pool: None,
        }
    }

    fn record(group: u32, state: char) -> ProcessRecord {
        ProcessRecord {
            pid: group,
            parent: 1,
            group,
            state,
            start: Some("different-leader-birth".into()),
        }
    }

    fn census(groups: &[u32]) -> Snapshot {
        groups
            .iter()
            .map(|group| (*group, record(*group, 'S')))
            .collect()
    }

    #[test]
    fn disk_reservation_probe_never_creates_or_repairs_accounting_state() {
        let fixture = Fixture::new();
        let missing = fixture.root.join("absent");
        let deadline = Instant::now() + Duration::from_secs(5);
        let worker = (Some(6), Some(30 * GIB));
        let probe = |root: PathBuf, worker, deadline| {
            let space = |_: &Path| Space::Drive;
            probe_at(root, &BuildRoots::default(), space, worker, deadline)
        };
        let idle = |root: PathBuf| {
            let report = probe(root, worker, deadline).unwrap();
            assert!(report.disk.is_empty());
            assert_eq!(report.separate_staging, None);
            assert_eq!(
                report.cpu,
                Some(BuildCpuReservation {
                    capacity_slots: 6,
                    reserved_slots: 0,
                })
            );
            assert_eq!(
                report.memory,
                Some(BuildMemoryReservation {
                    capacity_bytes: 30 * GIB,
                    reserved_bytes: 0,
                })
            );
        };
        idle(missing.clone());
        assert!(!missing.exists());
        let root = &fixture.registry.root;
        idle(root.clone());
        assert_eq!(fs::read_dir(root).unwrap().count(), 0);
        fixture.write_bytes(b"corrupt");
        assert!(probe(root.clone(), worker, deadline).is_err());
        assert_eq!(fixture.bytes(), b"corrupt");
        let before = fixture.write_entries(vec![Entry::from(&request(GIB, 0, &[7]))]);
        let error = probe(root.clone(), worker, Instant::now()).unwrap_err();
        assert!(error.detail.contains("deadline"));
        assert_eq!(fixture.bytes(), before);
        assert!(!root.join("lock").exists());
        // An unreadable CPU count or RAM leaves the disk report intact.
        let report = probe(root.clone(), (None, None), deadline).unwrap();
        assert!(report.disk.is_empty());
        assert_eq!((report.cpu, report.memory), (None, None));
        // A build from another boot holds neither slots nor RAM.
        fixture.write_entries(vec![Entry::from(&memory_request(500, 12))]);
        idle(root.clone());
    }

    /// A build that takes one of 16 slots, and is known to need `gib` of 30 GiB
    /// of RAM. Zero stands for a build that nothing is known about.
    fn memory_request(group: u32, gib: u64) -> Reservation {
        let bytes = std::num::NonZeroU64::new(gib * GIB);
        Reservation {
            group,
            memory: bytes.map(|bytes| MemoryReservation {
                need: BuildMemoryNeed {
                    bytes,
                    required: true,
                },
                capacity: Some(30 * GIB),
            }),
            ..cpu_request(1, 16, &[1])
        }
    }

    #[test]
    fn live_builds_and_a_new_one_share_the_ram() {
        // Whether the worker can read its RAM, and whether the need is binding.
        let (usual, waited, unreadable) = ((true, true), (true, false), (false, true));
        for (name, live, need, (readable, required), admitted) in [
            ("alone, needing too much", &[][..], 45, usual, true),
            ("exactly what is left", &[12, 8], 10, usual, true),
            ("more than is left", &[12, 8], 11, usual, false),
            ("beside one that takes it all", &[45], 1, usual, false),
            ("nothing known about it", &[20, 15], 0, usual, true),
            ("nothing known about others", &[0, 0], 45, usual, true),
            ("waited long enough", &[20, 15], 11, waited, true),
            ("RAM of the worker unknown", &[20, 15], 11, unreadable, true),
        ] {
            let fixture = Fixture::new();
            let groups: Vec<u32> = (600..).take(live.len()).collect();
            let entries = (groups.iter().zip(live))
                .map(|(group, gib)| Entry::from(&memory_request(*group, *gib)))
                .collect();
            let before = fixture.write_entries(entries);
            let mut request = memory_request(500, need);
            if let Some(memory) = &mut request.memory {
                memory.need.required = required;
                memory.capacity = memory.capacity.filter(|_| readable);
            }
            let admit = |alive: &[u32]| {
                fixture.registry.admit_with(
                    &request,
                    &mut || Ok((BTreeMap::from([(1, 200 * GIB)]), Instant::now())),
                    &mut || Ok(()),
                    |_| Ok(census(alive)),
                )
            };
            let reserved = live.iter().sum::<u64>() * GIB;
            match admit(&groups) {
                Ok(_) => {
                    assert!(admitted, "{name}");
                    let (entries, _) = fixture.registry.read().unwrap();
                    assert_eq!(reserved_memory(&entries), reserved + need * GIB, "{name}");
                    continue;
                }
                Err(failure) => {
                    assert!(!admitted, "{name}: {failure}");
                    assert_eq!(failure.reason, "capacity_busy", "{name}");
                    assert_eq!(
                        failure.cpu.unwrap().memory,
                        Some(MemoryRefusal {
                            requested_bytes: need * GIB,
                            capacity_bytes: 30 * GIB,
                            reserved_bytes: reserved,
                        }),
                        "{name}"
                    );
                    assert_eq!(fixture.bytes(), before, "{name}");
                }
            }
            // The others have ended without taking themselves out.
            admit(&[]).unwrap();
            let (entries, _) = fixture.registry.read().unwrap();
            assert_eq!(reserved_memory(&entries), need * GIB, "{name}");
        }
    }

    #[test]
    fn a_build_does_not_count_the_ram_held_for_its_upload_twice() {
        let fixture = Fixture::new();
        let held = memory_request(600, 20);
        fixture.write_entries(vec![Entry::from(&held)]);
        let mut build = memory_request(500, 20);
        let admit = |build: &Reservation| {
            fixture.registry.admit_with(
                build,
                &mut || Ok((BTreeMap::from([(1, 200 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[600])),
            )
        };
        assert_eq!(admit(&build).err().unwrap().reason, "capacity_busy");
        build.takes_over = Some(Hold::from(&held));
        admit(&build).unwrap();
        let (entries, _) = fixture.registry.read().unwrap();
        assert_eq!(reserved_memory(&entries), 20 * GIB);
    }

    /// A build reports its room on one disk. The daemon can hold it to that
    /// disk only if it knows which row belongs to the staging root (bd-m4cd8).
    #[test]
    fn a_staging_share_is_reported_apart_from_the_projects_disk() {
        let fixture = Fixture::new();
        let folder = |name: &str| {
            let path = fixture.root.join(name);
            fs::create_dir(&path).unwrap();
            path
        };
        let both = BuildRoots {
            projects: vec![folder("projects")],
            staging: Some(folder("staging")),
            cargo_cache: None,
        };
        let probe_in = |roots: &BuildRoots, projects: Space, staging: Space| {
            let space = |path: &Path| {
                if path.ends_with("staging") {
                    staging
                } else {
                    projects
                }
            };
            let deadline = Instant::now() + Duration::from_secs(60);
            probe_at(
                fixture.registry.root.clone(),
                roots,
                space,
                (Some(6), None),
                deadline,
            )
            .unwrap()
        };
        let probe = |roots: &BuildRoots| probe_in(roots, Space::Drive, Space::Share);
        let row = |reservation_row| Some(SeparateStagingDisk { reservation_row });
        // Known before the first build, or that one is held to the wrong disk.
        let idle = probe(&both);
        assert_eq!((idle.disk.len(), idle.separate_staging), (0, row(None)));

        let samples = super::super::scan::filesystem_sample(&both.projects).unwrap();
        let device = *samples.keys().next().unwrap();
        let mut live = Entry::from(&request(3 * GIB, 2 * GIB, &[device]));
        live.boot = boot_identity().unwrap();
        live.group = rustix::process::getpgrp().as_raw_nonzero().get() as u64;
        fixture.write_entries(vec![live.clone()]);
        // The test's two folders are on one device, so both rows show the build.
        for (projects, staging, apart) in [
            (Space::Drive, Space::Share, true),
            // A worker that builds in memory (bd-zlu8t).
            (Space::Drive, Space::Memory, true),
            (Space::Memory, Space::Share, true),
            (Space::Share, Space::Memory, true),
            (Space::Drive, Space::Drive, false),
            (Space::Share, Space::Drive, false),
            (Space::Memory, Space::Drive, false),
            // These can be the same share, or the same tmpfs.
            (Space::Share, Space::Share, false),
            (Space::Memory, Space::Memory, false),
        ] {
            let report = probe_in(&both, projects, staging);
            let (rows, mark) = if apart { (2, row(Some(0))) } else { (1, None) };
            let case = format!("projects {projects:?}, staging {staging:?}");
            assert_eq!(report.separate_staging, mark, "{case}");
            assert_eq!(report.disk.len(), rows, "{case}");
            assert_eq!(report.disk[0].reserved_bytes, 3 * GIB, "{case}");
        }
        for roots in [
            BuildRoots {
                projects: both.projects.clone(),
                ..Default::default()
            },
            BuildRoots {
                staging: both.staging.clone(),
                ..Default::default()
            },
        ] {
            let report = probe(&roots);
            assert_eq!(report.separate_staging, None, "{roots:?}");
            assert_eq!(report.disk.len(), 1, "{roots:?}");
        }
        // A build elsewhere leaves both disks without a row.
        live.devices = vec![device + 1];
        fixture.write_entries(vec![live]);
        let elsewhere = probe(&both);
        assert_eq!(
            (elsewhere.disk.len(), elsewhere.separate_staging),
            (0, row(None))
        );
    }

    /// bd-zlu8t: a build in memory was held to the free space of the projects
    /// drive, which it does not write to. This asks the kernel.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_folder_in_memory_is_told_from_one_on_a_drive() {
        // Linux keeps /dev in memory on every host and in containers.
        assert_eq!(Space::of(Path::new("/dev")), Space::Memory);
        assert_eq!(Space::of(Path::new("/usr")), Space::Drive);
        assert_eq!(Space::of(Path::new("/does/not/exist")), Space::Drive);
    }

    /// bd-q7cdr: trj keeps the Cargo cache on a drive of its own. Admission
    /// charges it, but the report covered only the projects and staging roots,
    /// so builds were refused after their upload.
    #[test]
    fn a_cargo_cache_on_its_own_filesystem_is_reported_even_without_builds() {
        let fixture = Fixture::new();
        let device_of = |path: &Path| {
            let samples = super::super::scan::filesystem_sample(&[path.to_owned()]).unwrap();
            *samples.keys().next().unwrap()
        };
        // A filesystem of its own on Linux and macOS.
        let elsewhere = Path::new("/dev");
        let (projects, cache) = (device_of(&fixture.root), device_of(elsewhere));
        assert_ne!(projects, cache);
        let probe = |cache: &Path, staging: Option<&Path>, on_share: bool| {
            probe_at(
                fixture.registry.root.clone(),
                &BuildRoots {
                    projects: vec![fixture.root.clone()],
                    staging: staging.map(Path::to_owned),
                    cargo_cache: Some(cache.to_owned()),
                },
                |path| {
                    if on_share && path == elsewhere {
                        Space::Share
                    } else {
                        Space::Drive
                    }
                },
                (Some(6), None),
                Instant::now() + Duration::from_secs(60),
            )
            .unwrap()
        };
        let reserved =
            |report: &BuildReservations| report.cargo_cache.map(|row| row.reserved_bytes);
        assert_eq!(reserved(&probe(elsewhere, None, false)), Some(0));
        assert_eq!(reserved(&probe(&fixture.root, None, false)), None);

        let mut live = Entry::from(&request(3 * GIB, 2 * GIB, &[projects]));
        live.boot = boot_identity().unwrap();
        live.group = rustix::process::getpgrp().as_raw_nonzero().get() as u64;
        for (devices, on_projects, on_cache) in [
            (vec![projects], 1, 0),
            (vec![projects, cache], 1, 3 * GIB),
            (vec![cache], 0, 3 * GIB),
        ] {
            live.devices = devices;
            fixture.write_entries(vec![live.clone()]);
            let report = probe(elsewhere, None, false);
            // Every build is judged by `disk`, so the cache stays out of it.
            assert_eq!(report.disk.len(), on_projects, "{:?}", live.devices);
            assert_eq!(reserved(&report), Some(on_cache), "{:?}", live.devices);
            // With the projects, or on a staging disk that all builds count on.
            assert_eq!(reserved(&probe(&fixture.root, None, false)), None);
            assert_eq!(reserved(&probe(elsewhere, Some(elsewhere), false)), None);
            // On a share only isolated builds are judged by its row.
            let share = probe(elsewhere, Some(elsewhere), true);
            assert!(share.separate_staging.is_some());
            assert_eq!(reserved(&share), Some(on_cache), "{:?}", live.devices);
        }
    }

    #[test]
    fn reported_cpu_slots_are_the_ones_admission_would_refuse_by() {
        let mut builds = Vec::new();
        for (group, reservation) in [
            (600, cpu_request(3, 12, &[1])),
            // CPUs are shared across filesystems, and a lower capacity binds.
            (601, cpu_request(2, 10, &[2])),
            // No CPU fields: charged the old default ceiling.
            (602, request(GIB, 0, &[1])),
        ] {
            let mut entry = Entry::from(&reservation);
            entry.group = group;
            builds.push(entry);
        }
        assert_eq!(cpu_charges(&builds, 16), (10, 13));
        let refusal = cpu_admission(&builds, &cpu_request(1, 16, &[3])).unwrap();
        assert_eq!(
            (refusal.capacity_slots, refusal.reserved_slots),
            cpu_charges(&builds, 16)
        );
        assert!(!refusal.fits());
        assert_eq!(cpu_charges(&[], 16), (16, 0));
    }

    #[test]
    fn disk_reservation_probe_counts_live_groups_once_per_involved_device() {
        let mut both = Entry::from(&request(5 * GIB, 9 * GIB, &[1, 2]));
        both.devices.push(1);
        let mut second = Entry::from(&request(3 * GIB, 13 * GIB, &[2]));
        second.group = 501;
        let mut dead = both.clone();
        dead.group = 502;
        let mut zombie = both.clone();
        zombie.group = 503;
        let mut rebooted = both.clone();
        rebooted.boot = OTHER_BOOT.to_owned();
        let mut entries = vec![both, second, dead, zombie, rebooted];
        let mut snapshot = census(&[500, 501]);
        snapshot.insert(503, record(503, 'Z'));
        retain_live(&mut entries, BOOT, &snapshot);
        assert_eq!(
            reservation_rows(
                &entries,
                Samples::from([(1, 60 * GIB), (2, 50 * GIB), (3, GIB)])
            ),
            [
                BuildDiskReservation {
                    free_bytes: 60 * GIB,
                    reserved_bytes: 5 * GIB,
                    floor_bytes: 9 * GIB,
                    written_bytes: 0,
                },
                BuildDiskReservation {
                    free_bytes: 50 * GIB,
                    reserved_bytes: 8 * GIB,
                    floor_bytes: 13 * GIB,
                    written_bytes: 0,
                },
            ]
        );
        let huge = Entry::from(&request(i64::MAX as u64, 0, &[1]));
        let rows = reservation_rows(
            &[huge.clone(), huge.clone(), huge],
            Samples::from([(1, GIB)]),
        );
        assert_eq!(rows[0].reserved_bytes, u64::MAX);
    }

    #[test]
    fn darwin_census_accepts_question_mark_states_and_keeps_them_alive() {
        // bd-73pj1: macOS ps prints `?` for a process still forking and `?E`
        // for one that has started exiting. Lines seen on mminiold and
        // mac-studio; neither may fail the whole census.
        for (line, expected) in [
            ("61673   958 61673 ?Es", (61673, 958, 61673, '?')),
            ("  412   409   409 ?", (412, 409, 409, '?')),
            ("  413   409   409 ?E", (413, 409, 409, '?')),
            ("    1     0     1 Ss", (1, 0, 1, 'S')),
            ("  900     1   900 Z", (900, 1, 900, 'Z')),
        ] {
            assert_eq!(
                parse_darwin_census_line(line).unwrap(),
                expected,
                "{line:?}"
            );
        }
        let forking = ProcessRecord {
            state: '?',
            ..record(409, 'S')
        };
        assert!(
            forking.is_alive(),
            "a `?` process still holds its group open"
        );
    }

    fn member(pid: u32, parent: u32, group: u32, start: Option<&str>) -> (u32, ProcessRecord) {
        (
            pid,
            ProcessRecord {
                pid,
                parent,
                group,
                state: 'S',
                start: start.map(str::to_owned),
            },
        )
    }

    #[test]
    fn launcher_scaffolding_covers_the_pre_workload_watchdog_tree_only() {
        // bd-jp071 shape: leader shell 10 -> guardian 11 -> supervisor 12 ->
        // workload 13; watchdog 20 is the leader's other child, with its
        // transient `sleep` 21. Group 10 throughout.
        const GROUP: u32 = 10;
        const SUPERVISOR: u32 = 12;
        let controls = BTreeSet::from([12, 11, 10]);
        let initial: Snapshot = [
            member(10, 1, GROUP, None),
            member(11, 10, GROUP, None),
            member(12, 11, GROUP, None),
            member(20, 10, GROUP, None),
            member(21, 20, GROUP, None),
            member(99, 10, 99, None), // other group: never a root
        ]
        .into_iter()
        .collect();
        let roots = scaffolding_roots(&initial, GROUP, SUPERVISOR, &controls);
        assert_eq!(roots.keys().copied().collect::<Vec<_>>(), vec![20]);

        let finished: Snapshot = [
            member(10, 1, GROUP, None),
            member(11, 10, GROUP, None),
            member(12, 11, GROUP, None),
            member(20, 10, GROUP, None),
            member(22, 20, GROUP, None), // watchdog's next sleep
            member(23, 22, GROUP, None), // and anything under it
            member(14, 1, GROUP, None),  // workload grandchild, orphaned to launchd
            member(15, 12, GROUP, None), // a late supervisor child
            member(16, 15, GROUP, None), // workload descendant
            member(40, 10, GROUP, None), // a later leader child: not pre-workload
            member(41, 11, GROUP, None), // a later guardian child
        ]
        .into_iter()
        .collect();
        let scaffolding = |pid: u32| {
            is_launcher_scaffolding(&finished[&pid], &finished, &roots, GROUP, SUPERVISOR)
        };
        for pid in [20, 22, 23] {
            assert!(scaffolding(pid), "pid {pid} is launcher scaffolding");
        }
        for pid in [14, 15, 16, 40, 41] {
            assert!(!scaffolding(pid), "pid {pid} must stay a background writer");
        }
    }

    #[test]
    fn launcher_scaffolding_requires_the_recorded_root_identity() {
        const GROUP: u32 = 10;
        let roots: Snapshot = [member(20, 10, GROUP, Some("birth-a"))]
            .into_iter()
            .collect();
        let check = |record: (u32, ProcessRecord)| {
            let snapshot: Snapshot = [
                member(10, 1, GROUP, Some("leader")),
                member(12, 11, GROUP, Some("supervisor")),
                record.clone(),
            ]
            .into_iter()
            .collect();
            is_launcher_scaffolding(&record.1, &snapshot, &roots, GROUP, 12)
        };
        assert!(check(member(20, 10, GROUP, Some("birth-a"))));
        // A reused pid: new birth, or reparented under the supervisor.
        assert!(!check(member(20, 10, GROUP, Some("birth-b"))));
        assert!(!check(member(20, 12, GROUP, Some("birth-a"))));
        // A root that left the build group is no longer scaffolding.
        assert!(!check(member(20, 10, 77, Some("birth-a"))));
        // A parent cycle in a torn census terminates and fails closed.
        let cycle: Snapshot = [member(30, 31, GROUP, None), member(31, 30, GROUP, None)]
            .into_iter()
            .collect();
        assert!(!is_launcher_scaffolding(
            &cycle[&30],
            &cycle,
            &roots,
            GROUP,
            12
        ));
    }

    #[test]
    fn darwin_census_still_rejects_malformed_lines() {
        for line in [
            "",
            "1 2 3",
            "1 2 3 S extra",
            "x 1 1 S",
            "1 x 1 S",
            "1 1 x S",
            "-1 1 1 S",
            "0 0 0 S",
            "5 1 5 !",
            "5 1 5 -",
        ] {
            assert!(parse_darwin_census_line(line).is_err(), "{line:?}");
        }
    }

    fn cpu_request(slots: u32, capacity: u32, devices: &[u64]) -> Reservation {
        Reservation {
            cpu: Some(CpuReservation {
                slots,
                capacity,
                required: true,
            }),
            ..request(GIB, 0, devices)
        }
    }

    #[test]
    fn a_source_upload_takes_one_slot_and_is_never_refused_for_cpu() {
        let fixture = Fixture::new();
        let mut held = Entry::from(&cpu_request(4, 4, &[1]));
        held.group = 600;
        fixture.write_entries(vec![held]);
        let admit = |reservation: &Reservation| {
            fixture.registry.admit_with(
                reservation,
                &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[500, 600])),
            )
        };
        // All slots are held for the build whose source this is.
        let mut upload = cpu_request(1, 4, &[1]);
        upload.cpu = Some(CpuReservation {
            capacity: 4,
            ..CpuReservation::for_source_upload().unwrap()
        });
        admit(&upload).unwrap();
        let (entries, _) = fixture.registry.read().unwrap();
        assert_eq!(entries[1].cpu_slots, Some(1));
        assert_eq!(cpu_charges(&entries, 4), (4, 5));

        // Another build is refused, by one slot more and not by eight.
        let mut other = cpu_request(1, 4, &[1]);
        other.group = 700;
        let refusal = admit(&other).err().unwrap();
        assert_eq!(refusal.cpu.unwrap().reserved_slots, 5);

        // Its disk room is checked as before.
        let fixture = Fixture::new();
        upload.budget = 21 * GIB;
        let refusal = fixture
            .registry
            .admit_with(
                &upload,
                &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[500])),
            )
            .err()
            .unwrap();
        assert_eq!(refusal.reason, "admission");
    }

    #[test]
    fn cpu_admission_spans_filesystems_and_retains_the_lowest_active_capacity() {
        let fixture = Fixture::new();
        let mut old = Entry::from(&cpu_request(3, 4, &[2]));
        old.group = 600;
        old.extra.insert(
            "future_evidence".into(),
            serde_json::json!({"retain": true}),
        );
        let before = fixture.write_entries(vec![old]);
        let failure = fixture
            .registry
            .admit_with(
                &cpu_request(2, 8, &[1]),
                &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[500, 600])),
            )
            .err()
            .unwrap();
        assert_eq!(failure.reason, "capacity_busy");
        let cpu = failure.cpu.unwrap();
        assert_eq!(cpu.requested_slots, 2);
        assert_eq!(cpu.capacity_slots, 4);
        assert_eq!(cpu.reserved_slots, 3);
        assert_eq!(
            fixture.bytes(),
            before,
            "refusal must not publish a reservation"
        );

        fixture
            .registry
            .admit_with(
                &cpu_request(1, 8, &[1]),
                &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| panic!("the remaining slot fits without retiring any owner"),
            )
            .unwrap();
        let (entries, _) = fixture.registry.read().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0].extra["future_evidence"],
            serde_json::json!({"retain": true})
        );
        assert_eq!(entries[1].cpu_slots, Some(1));
        assert_eq!(entries[1].cpu_capacity, Some(8));
    }

    #[test]
    fn unknown_legacy_and_live_descendants_keep_the_cpu_pool_reserved() {
        for cpu in [
            None,
            Some(CpuReservation {
                slots: 4,
                capacity: 4,
                required: true,
            }),
        ] {
            for leader_state in ['S', 'Z'] {
                let fixture = Fixture::new();
                let mut previous = request(GIB, 0, &[2]);
                previous.group = 600;
                previous.cpu = cpu;
                let before = fixture.write_entries(vec![Entry::from(&previous)]);
                let mut snapshot = BTreeMap::from([(600, record(600, leader_state))]);
                snapshot.insert(
                    601,
                    ProcessRecord {
                        pid: 601,
                        ..record(600, 'S')
                    },
                );
                let failure = fixture
                    .registry
                    .admit_with(
                        &cpu_request(1, 4, &[1]),
                        &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                        &mut || Ok(()),
                        |_| Ok(snapshot.clone()),
                    )
                    .err()
                    .unwrap();
                assert_eq!(failure.reason, "capacity_busy");
                assert_eq!(failure.cpu.unwrap().reserved_slots, 4);
                assert_eq!(fixture.bytes(), before);
            }
        }
    }

    /// An entry as a 2.1.36/2.1.37 dispatcher's legacy monitor writes it: no
    /// CPU fields.
    fn legacy_entry(group: u64) -> Entry {
        let mut entry = Entry::from(&request(GIB, 0, &[2]));
        entry.group = group;
        assert_eq!((entry.cpu_slots, entry.cpu_capacity), (None, None));
        entry
    }

    #[test]
    fn a_live_legacy_entry_is_charged_the_old_default_job_ceiling_not_the_pool() {
        // 2.1.37's default `CARGO_BUILD_JOBS` ceiling is 8, so a 64- or 10-slot
        // worker keeps its remaining slots for new builds beside one old build.
        for (capacity, remaining) in [(64, 56), (10, 2)] {
            let fixture = Fixture::new();
            let before = fixture.write_entries(vec![legacy_entry(600)]);
            let failure = fixture
                .registry
                .admit_with(
                    &cpu_request(remaining + 1, capacity, &[1]),
                    &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                    &mut || Ok(()),
                    |_| Ok(census(&[500, 600])),
                )
                .err()
                .unwrap();
            assert_eq!(failure.reason, "capacity_busy");
            let cpu = failure.cpu.unwrap();
            assert_eq!(cpu.capacity_slots, capacity);
            assert_eq!(cpu.reserved_slots, 8);
            assert_eq!(cpu.requested_slots, remaining + 1);
            assert_eq!(fixture.bytes(), before, "refusal must not publish");

            fixture
                .registry
                .admit_with(
                    &cpu_request(remaining, capacity, &[1]),
                    &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                    &mut || Ok(()),
                    |_| panic!("capacity minus the legacy charge fits without a census"),
                )
                .unwrap();
            let (entries, _) = fixture.registry.read().unwrap();
            assert_eq!(entries.len(), 2);
            assert_eq!((entries[0].group, entries[0].cpu_slots), (600, None));
            assert_eq!(entries[1].cpu_slots, Some(remaining));
            assert_eq!(entries[1].cpu_capacity, Some(capacity));
        }
    }

    #[test]
    fn legacy_charges_add_up_and_only_the_census_retires_them() {
        let fixture = Fixture::new();
        let before = fixture.write_entries(vec![legacy_entry(600), legacy_entry(700)]);
        // Two old builds on a 10-slot worker are charged 16: nothing fits.
        let failure = fixture
            .registry
            .admit_with(
                &cpu_request(1, 10, &[1]),
                &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[500, 600, 700])),
            )
            .err()
            .unwrap();
        assert_eq!(failure.reason, "capacity_busy");
        let cpu = failure.cpu.unwrap();
        assert_eq!(cpu.capacity_slots, 10);
        assert_eq!(cpu.reserved_slots, 16);
        assert_eq!(fixture.bytes(), before, "refusal must not publish");

        // Once the census proves one dead, the other's charge leaves 2 slots.
        fixture
            .registry
            .admit_with(
                &cpu_request(2, 10, &[1]),
                &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[500, 600])),
            )
            .unwrap();
        let (entries, _) = fixture.registry.read().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!((entries[0].group, entries[0].cpu_slots), (600, None));
        assert_eq!(entries[1].cpu_slots, Some(2));
    }

    #[test]
    fn new_format_entries_are_charged_their_exact_grant_beside_legacy_ones() {
        let fixture = Fixture::new();
        // An exact grant above the legacy charge is not clamped to it.
        let mut granted = Entry::from(&cpu_request(12, 64, &[2]));
        granted.group = 700;
        let mut small = Entry::from(&cpu_request(3, 64, &[2]));
        small.group = 800;
        let before = fixture.write_entries(vec![legacy_entry(600), granted, small]);
        // 8 (legacy) + 12 + 3 = 23 of 64 reserved.
        let failure = fixture
            .registry
            .admit_with(
                &cpu_request(42, 64, &[1]),
                &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[500, 600, 700, 800])),
            )
            .err()
            .unwrap();
        assert_eq!(failure.reason, "capacity_busy");
        let cpu = failure.cpu.unwrap();
        assert_eq!(cpu.capacity_slots, 64);
        assert_eq!(cpu.reserved_slots, 23);
        assert_eq!(fixture.bytes(), before, "refusal must not publish");

        fixture
            .registry
            .admit_with(
                &cpu_request(41, 64, &[1]),
                &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| panic!("the exact remainder fits without a census"),
            )
            .unwrap();
        let (entries, _) = fixture.registry.read().unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.cpu_slots)
                .collect::<Vec<_>>(),
            [None, Some(12), Some(3), Some(41)]
        );
    }

    #[test]
    fn cpu_reclaim_requires_complete_census_then_resamples_disk() {
        let fixture = Fixture::new();
        let mut old_boot = Entry::from(&cpu_request(4, 4, &[2]));
        old_boot.boot = OTHER_BOOT.into();
        old_boot.group = 600;
        let mut dead_legacy = Entry::from(&request(GIB, 0, &[2]));
        dead_legacy.group = 700;
        let before = fixture.write_entries(vec![old_boot, dead_legacy]);
        let request = cpu_request(4, 4, &[1]);
        let failure = fixture
            .registry
            .admit_with(
                &request,
                &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| Err(Failure::unavailable("incomplete census")),
            )
            .err()
            .unwrap();
        assert_eq!(failure.reason, "monitor_unavailable");
        assert_eq!(fixture.bytes(), before);

        let first = Instant::now();
        let second = first + Duration::from_millis(1);
        let mut samples = [first, second].into_iter();
        let admission = fixture
            .registry
            .admit_with(
                &request,
                &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), samples.next().unwrap())),
                &mut || Ok(()),
                |_| Ok(census(&[500, 600])),
            )
            .unwrap();
        assert_eq!(admission.sampled_at, second);
        let (entries, _) = fixture.registry.read().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].group, 500);
        assert_eq!(entries[0].cpu_slots, Some(4));
    }

    #[test]
    fn cpu_capacity_is_atomic_with_disk_reservations() {
        use std::sync::{Arc, Barrier};
        let fixture = Fixture::new();
        let ready = Arc::new(Barrier::new(2));
        let workers: Vec<_> = [500, 600]
            .into_iter()
            .map(|group| {
                let root = fixture.registry.root.clone();
                let lock_timeout = fixture.registry.lock_timeout;
                let ready = Arc::clone(&ready);
                std::thread::spawn(move || {
                    let registry = Registry::at(root, lock_timeout).unwrap();
                    let mut request = cpu_request(3, 4, &[u64::from(group)]);
                    request.group = group;
                    ready.wait();
                    registry.admit_with(
                        &request,
                        &mut || {
                            Ok((
                                BTreeMap::from([(u64::from(group), 20 * GIB)]),
                                Instant::now(),
                            ))
                        },
                        &mut || Ok(()),
                        |_| Ok(census(&[500, 600])),
                    )
                })
            })
            .collect();
        let outcomes: Vec<_> = workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect();
        assert_eq!(outcomes.iter().filter(|outcome| outcome.is_ok()).count(), 1);
        let failure = outcomes
            .iter()
            .find_map(|outcome| outcome.as_ref().err())
            .unwrap();
        assert_eq!(failure.reason, "capacity_busy");
        assert_eq!(failure.cpu.unwrap().reserved_slots, 3);
        let (entries, _) = fixture.registry.read().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].cpu_slots, Some(3));
    }

    /// A live build with this budget and a 10 GiB floor on device 1.
    fn build(group: u64, budget: u64) -> Entry {
        let mut entry = Entry::from(&request(budget, 10 * GIB, &[1]));
        entry.group = group;
        entry
    }

    /// Its count, on a device that nothing else uses.
    fn written(entry: &Entry, free_at_admission: u64, bytes: u64) -> Written {
        Written {
            boot: entry.boot.clone(),
            group: entry.group,
            leader_start: entry.leader_start.clone(),
            device: 1,
            free_at_admission,
            free_at_count: free_at_admission - bytes,
            bytes,
            counted_at_ns: crate::control_clock::continuous_ns().unwrap(),
        }
    }

    fn admit_on_device_1(
        fixture: &Fixture,
        budget: u64,
        free: u64,
        live: &[u32],
    ) -> Result<Admission> {
        fixture.registry.admit_with(
            &request(budget, 10 * GIB, &[1]),
            &mut || Ok((Samples::from([(1, free)]), Instant::now())),
            &mut || Ok(()),
            |_| Ok(census(live)),
        )
    }

    /// Ask for `budget` on device 1 for the running build of `group`.
    fn extend_on_device_1(
        registry: &Registry,
        group: u32,
        budget: u64,
        free: u64,
        live: &[u32],
    ) -> Result<bool> {
        let mut reservation = request(budget, 10 * GIB, &[1]);
        reservation.group = group;
        registry.extend_with(
            &reservation,
            None,
            &mut || Ok((Samples::from([(1, free)]), Instant::now())),
            &mut || Ok(()),
            |_| Ok(census(live)),
        )
    }

    /// bd-xehux.3: held room keeps other builds out, and only the build it was
    /// held for gets past it, in one step.
    #[test]
    fn held_room_becomes_the_entry_of_the_build_it_was_held_for() {
        let fixture = Fixture::new();
        let reservation = |group, budget, slots| {
            let mut reservation = cpu_request(slots, 4, &[1]);
            reservation.group = group;
            reservation.budget = budget;
            reservation.floor = 10 * GIB;
            reservation
        };
        let admit = |reservation: &Reservation, free, live: &[u32]| {
            fixture.registry.admit_with(
                reservation,
                &mut || Ok((Samples::from([(1, free)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(live)),
            )
        };
        let groups = || -> Vec<(u64, u64)> {
            (fixture.registry.read().unwrap().0.iter())
                .map(|entry| (entry.group, entry.budget))
                .collect()
        };
        let holder = reservation(500, 20 * GIB, 3);
        let hold = Hold::from(&holder);
        assert!(!fixture.registry.holds(&hold).unwrap());
        admit(&holder, 30 * GIB, &[500]).unwrap();
        assert!(fixture.registry.holds(&hold).unwrap());

        // Another build finds no slots, and with enough slots no space.
        let refused = |reservation: &Reservation| {
            let before = fixture.bytes();
            let refusal = admit(reservation, 30 * GIB, &[500, 600, 700]);
            assert_eq!(fixture.bytes(), before, "a refusal leaves the room held");
            refusal.err().unwrap().reason
        };
        assert_eq!(refused(&reservation(600, GIB, 2)), "capacity_busy");
        assert_eq!(refused(&reservation(600, GIB, 1)), "admission");
        // Naming other room, or that of an earlier process with the same
        // number, gives a build nothing.
        let mut other = reservation(600, GIB, 1);
        other.takes_over = Some(Hold {
            leader_start: "an earlier process".into(),
            ..hold.clone()
        });
        assert_eq!(refused(&other), "admission");

        // Its own build needs exactly what is held. One that needs more than
        // there is gets nothing, and the room stays held for a second try.
        let mut build = reservation(700, 20 * GIB + 1, 3);
        build.takes_over = Some(hold.clone());
        assert_eq!(refused(&build), "admission");
        build.budget = 20 * GIB;
        admit(&build, 30 * GIB, &[500, 700]).unwrap();
        assert_eq!(groups(), [(700, 20 * GIB)]);
        assert!(!fixture.registry.holds(&hold).unwrap());

        // Room that was lost meanwhile gives no claim: the build is admitted
        // like any other, or refused.
        build.group = 800;
        assert_eq!(refused(&build), "capacity_busy");
        admit(&build, 30 * GIB, &[800]).unwrap();
        assert_eq!(groups(), [(800, 20 * GIB)]);
    }

    /// Space that shrank during the upload does not take the held room back,
    /// down to the build's own budget and half of what others may still write.
    #[test]
    fn a_build_with_held_room_is_not_refused_for_space_lost_during_its_upload() {
        let launch = |held: Option<u64>, budget, free| {
            let fixture = Fixture::new();
            let running = build(400, 20 * GIB);
            fixture.write_entries(vec![running.clone()]);
            // Of its 20 GiB the running build has written 12, so it may write
            // 8 more. The held room and the floor take 30 of the 38 GiB free.
            let count = written(&running, 50 * GIB, 12 * GIB);
            fixture.registry.publish_written(&count).unwrap();
            let live = [400, 500, 700];
            let admit = |reservation: &Reservation, free| {
                fixture.registry.admit_with(
                    reservation,
                    &mut || Ok((Samples::from([(1, free)]), Instant::now())),
                    &mut || Ok(()),
                    |_| Ok(census(&live)),
                )
            };
            let mut build = request(budget, 10 * GIB, &[1]);
            build.group = 700;
            if let Some(held) = held {
                let mut holder = request(held, 10 * GIB, &[1]);
                holder.group = 500;
                admit(&holder, 38 * GIB).unwrap();
                build.takes_over = Some(Hold::from(&holder));
            }
            // The count is too old by the launch, or could not be made.
            fixture.registry.forget_written(400);
            admit(&build, free)
                .map(|_| ())
                .map_err(|failure| failure.reason)
        };
        let refused = Err("admission");
        // All 20 GiB of the running build count again. Half of them do here.
        assert_eq!(launch(Some(20 * GIB), 20 * GIB, 40 * GIB), Ok(()));
        assert_eq!(launch(Some(20 * GIB), 20 * GIB, 40 * GIB - 1), refused);
        // Without held room, or with less than the build needs, all count.
        for held in [None, Some(20 * GIB - 1), Some(1)] {
            assert_eq!(launch(held, 20 * GIB, 50 * GIB - 1), refused, "{held:?}");
            assert_eq!(launch(held, 20 * GIB, 50 * GIB), Ok(()), "{held:?}");
        }
    }

    /// Room held on one disk of a build says nothing about its other disks.
    /// There, for example on the one with the Cargo cache, other builds keep
    /// all of what they have reserved (bd-k6j9g).
    #[test]
    fn held_room_on_one_disk_gives_a_build_no_advantage_on_another() {
        let fixture = Fixture::new();
        let admit = |reservation: &Reservation, free: &[(u64, u64)]| {
            fixture.registry.admit_with(
                reservation,
                &mut || Ok((free.iter().copied().collect(), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[400, 500, 700])),
            )
        };
        let mut running = request(20 * GIB, 10 * GIB, &[2]);
        running.group = 400;
        admit(&running, &[(2, 30 * GIB)]).unwrap();
        let mut holder = request(20 * GIB, 10 * GIB, &[1]);
        holder.group = 500;
        admit(&holder, &[(1, 30 * GIB)]).unwrap();

        let mut build = request(20 * GIB, 10 * GIB, &[1, 2]);
        build.group = 700;
        build.takes_over = Some(Hold::from(&holder));
        // Disk 2 needs the floor of 10 GiB, the 20 of this build and the 20 of
        // the running one. Half of those last 20 would do if it were held.
        let refused = admit(&build, &[(1, 30 * GIB), (2, 50 * GIB - 1)]);
        assert_eq!(refused.err().unwrap().reason, "admission");
        admit(&build, &[(1, 30 * GIB), (2, 50 * GIB)]).unwrap();
    }

    /// bd-vc7ab, bd-xpan4.12: a build that outgrew its budget may take what
    /// nobody else has a claim to and half of what others may still write,
    /// down to the last byte and no further.
    #[test]
    fn a_running_build_gets_a_larger_budget_beside_half_of_what_others_may_write() {
        let fixture = Fixture::new();
        let mut other = build(600, 20 * GIB);
        other.extra.insert("newer".into(), true.into());
        let before = fixture.write_entries(vec![build(500, 8 * GIB), other]);
        let extend = |budget, free, live: &[u32]| {
            extend_on_device_1(&fixture.registry, 500, budget, free, live)
        };
        // The floor needs 10 GiB and the other build may still write 20.
        let refused = extend(12 * GIB, 32 * GIB - 1, &[500, 600]).unwrap_err();
        assert_eq!(refused.reason, "admission");
        assert_eq!(fixture.bytes(), before);
        assert!(extend(12 * GIB, 32 * GIB, &[500, 600]).unwrap());
        assert!(extend(12 * GIB, 42 * GIB - 1, &[500, 600]).unwrap());
        assert!(!extend(12 * GIB, 42 * GIB, &[500, 600]).unwrap());
        let (entries, _) = fixture.registry.read().unwrap();
        let budgets: Vec<_> = (entries.iter())
            .map(|entry| (entry.group, entry.budget, entry.extra.len()))
            .collect();
        assert_eq!(budgets, [(500, 12 * GIB, 0), (600, 20 * GIB, 1)]);

        // The other has written 8 of its 20 GiB, so half of 12 is held back.
        let other = fixture.registry.read().unwrap().0.remove(1);
        let count = written(&other, 50 * GIB, 8 * GIB);
        fixture.registry.publish_written(&count).unwrap();
        assert!(extend(12 * GIB, 28 * GIB - 1, &[500, 600]).is_err());
        assert!(extend(12 * GIB, 28 * GIB, &[500, 600]).unwrap());

        // A build that has ended holds nothing back.
        assert!(!extend(30 * GIB, 40 * GIB, &[500]).unwrap());
        // The next admission is charged the larger budget.
        assert!(admit_on_device_1(&fixture, GIB, 41 * GIB - 1, &[500]).is_err());
        // A new build never gets what another one has reserved.
        fixture.write_entries(vec![build(500, 12 * GIB), build(700, 20 * GIB)]);
        assert!(admit_on_device_1(&fixture, GIB, 43 * GIB - 1, &[500, 700]).is_err());
        admit_on_device_1(&fixture, GIB, 43 * GIB, &[500, 700]).unwrap();
    }

    /// The count of what this build wrote is not charged to it again.
    #[test]
    fn a_larger_budget_is_charged_only_for_what_the_build_has_not_written_yet() {
        let fixture = Fixture::new();
        let running = build(500, 8 * GIB);
        fixture.write_entries(vec![running.clone()]);
        // Admitted at 30 GiB free, it wrote 9: 21 are left and the floor needs
        // 10, so 11 more fit on top of the 9.
        let count = written(&running, 30 * GIB, 9 * GIB);
        fixture.registry.publish_written(&count).unwrap();
        let extend = |budget| extend_on_device_1(&fixture.registry, 500, budget, 21 * GIB, &[500]);
        assert!(extend(20 * GIB + 1).is_err());
        extend(20 * GIB).unwrap();

        // The published count may be older than the walk that made the build
        // ask. What it has just counted itself replaces it.
        fixture.write_entries(vec![running.clone()]);
        let older = written(&running, 30 * GIB, 2 * GIB);
        fixture.registry.publish_written(&older).unwrap();
        assert!(extend(20 * GIB).is_err());
        fixture
            .registry
            .extend_with(
                &request(20 * GIB, 10 * GIB, &[1]),
                Some(&count),
                &mut || Ok((Samples::from([(1, 21 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[500])),
            )
            .unwrap();
    }

    /// Other admissions wait for the same lock for two seconds only.
    #[test]
    fn a_larger_budget_that_fits_needs_no_census_and_a_withdrawn_request_writes_nothing() {
        let fixture = Fixture::new();
        let before = fixture.write_entries(vec![build(500, 8 * GIB), build(600, 8 * GIB)]);
        let extend = |free: u64, proceed: &mut dyn FnMut() -> Result<()>| {
            fixture.registry.extend_with(
                &request(12 * GIB, 10 * GIB, &[1]),
                None,
                &mut || Ok((Samples::from([(1, free)]), Instant::now())),
                &mut || proceed(),
                |_| Err(Failure::unavailable("counted the processes")),
            )
        };
        let mut asked = 0;
        let withdrawn = extend(30 * GIB, &mut || {
            asked += 1;
            if asked == 1 {
                Ok(())
            } else {
                Err(Failure::unavailable("withdrawn"))
            }
        });
        assert_eq!(withdrawn.unwrap_err().detail, "withdrawn");
        assert_eq!(fixture.bytes(), before);
        extend(30 * GIB, &mut || Ok(())).unwrap();
        // Without the room it does look for builds that have ended.
        let counted = extend(30 * GIB - 1, &mut || Ok(())).unwrap_err();
        assert_eq!(counted.detail, "counted the processes");
    }

    #[test]
    fn a_larger_budget_needs_the_builds_own_entry_and_the_same_filesystem() {
        let fixture = Fixture::new();
        let mut reborn = build(500, 8 * GIB);
        reborn.leader_start = "another-owner".into();
        for (entries, live) in [
            (Vec::new(), vec![500]),
            (vec![build(600, GIB)], vec![500, 600]),
            (vec![reborn], vec![500]),
        ] {
            let before = fixture.write_entries(entries);
            let refused =
                extend_on_device_1(&fixture.registry, 500, 9 * GIB, 100 * GIB, &live).unwrap_err();
            assert!(refused.detail.contains("no reservation of this build"));
            assert_eq!(fixture.bytes(), before);
        }
        let before = fixture.write_entries(vec![build(500, 8 * GIB)]);
        let changed = fixture.registry.extend_with(
            &request(9 * GIB, 10 * GIB, &[1]),
            None,
            &mut || Ok((Samples::from([(2, 100 * GIB)]), Instant::now())),
            &mut || Ok(()),
            |_| Ok(census(&[500])),
        );
        assert!(changed.is_err());
        assert_eq!(fixture.bytes(), before);
    }

    /// bd-xehux.2: isolate byte boundaries from real free-space drift. Use
    /// the locked admission path twice, in both possible launch orders.
    #[test]
    fn two_dispatchers_share_one_floor_and_recheck_after_external_growth() {
        let boundary = 55 * GIB;
        for reverse in [false, true] {
            for free in [boundary - 1, boundary, boundary + 1] {
                let fixture = Fixture::new();
                let mut a = request(22 * GIB, 8 * GIB, &[1]);
                a.group = 600;
                let b = request(25 * GIB, 5 * GIB, &[1]);
                let (first, last) = if reverse { (b, a) } else { (a, b) };
                let admit = |owner: &Reservation, available| {
                    fixture.registry.admit_with(
                        owner,
                        &mut || Ok((Samples::from([(1, available)]), Instant::now())),
                        &mut || Ok(()),
                        |_| Ok(census(&[500, 600])),
                    )
                };
                admit(&first, boundary).unwrap();
                let before = fixture.bytes();
                let second = admit(&last, free);
                if free < boundary {
                    let failure = second.err().unwrap();
                    assert_eq!(failure.reason, "admission");
                    assert_eq!(failure.free, free);
                    assert_eq!(fixture.bytes(), before);
                    // The byte taken between observation and launch is back.
                    admit(&last, boundary).unwrap();
                } else {
                    assert_eq!(second.unwrap().floors[&1], 8 * GIB);
                }
                let (entries, _) = fixture.registry.read().unwrap();
                assert_eq!(entries.len(), 2);
                let rows = reservation_rows(&entries, Samples::from([(1, free.max(boundary))]));
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0].reserved_bytes, 47 * GIB);
                assert_eq!(rows[0].floor_bytes, 8 * GIB);
            }
        }
    }

    #[test]
    fn two_dispatchers_wait_for_cpu_across_devices_and_reclaim_on_reboot() {
        let fixture = Fixture::new();
        let mut a = cpu_request(4, 4, &[1]);
        a.group = 600;
        a.budget = 22 * GIB;
        a.floor = 8 * GIB;
        let mut b = cpu_request(1, 4, &[2]);
        b.budget = 25 * GIB;
        b.floor = 5 * GIB;
        let admit = |owner: &Reservation, free: Samples| {
            fixture.registry.admit_with(
                owner,
                &mut || Ok((free.clone(), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[600])),
            )
        };
        admit(&a, Samples::from([(1, 54 * GIB)])).unwrap();
        let before = fixture.bytes();
        let separate = Samples::from([(2, 30 * GIB)]);
        let failure = admit(&b, separate.clone()).err().unwrap();
        assert_eq!(failure.reason, "capacity_busy");
        assert_eq!(failure.cpu.unwrap().reserved_slots, 4);
        assert_eq!(fixture.bytes(), before);

        // A's disk floor does not follow it to device 2. A build spanning
        // both devices must still fit on the shared one, even with CPU room.
        b.cpu = None;
        b.devices.insert(1);
        let both = Samples::from([(1, 54 * GIB), (2, 30 * GIB)]);
        let failure = admit(&b, both.clone()).err().unwrap();
        assert_eq!(failure.reason, "admission");
        assert_eq!(failure.free, 54 * GIB);
        assert_eq!(fixture.bytes(), before);

        // The same process group number on another boot is not the owner.
        b.boot = OTHER_BOOT.into();
        b.cpu = cpu_request(1, 4, &[1, 2]).cpu;
        let admitted = admit(&b, both).unwrap();
        assert_eq!(admitted.floors, Samples::from([(1, 5 * GIB), (2, 5 * GIB)]));
        assert_eq!(fixture.registry.read().unwrap().0.len(), 1);
    }

    /// Of two raises at the same moment, one is charged for the other. It is
    /// refused, or it is the one that has to stop first (bd-xpan4.12).
    #[test]
    fn two_raises_at_once_are_charged_for_each_other() {
        use std::sync::{Arc, Barrier};

        // Beside the floor of 10 GiB, the first needs 12 GiB and half of 8, the
        // second 12 GiB and half of 12. With 30 GiB free the first leaves the
        // other its whole budget.
        for (free, expected, budgets) in [
            (28 * GIB - 1, [Ok(true), Err("admission")], 20 * GIB),
            (30 * GIB, [Ok(false), Ok(true)], 24 * GIB),
        ] {
            let fixture = Fixture::new();
            fixture.write_entries(vec![build(500, 8 * GIB), build(600, 8 * GIB)]);
            let ready = Arc::new(Barrier::new(2));
            let builds: Vec<_> = [500, 600]
                .into_iter()
                .map(|group| {
                    let root = fixture.registry.root.clone();
                    let lock_timeout = fixture.registry.lock_timeout;
                    let ready = Arc::clone(&ready);
                    std::thread::spawn(move || {
                        let registry = Registry::at(root, lock_timeout).unwrap();
                        ready.wait();
                        extend_on_device_1(&registry, group, 12 * GIB, free, &[500, 600])
                    })
                })
                .collect();
            let mut raised: Vec<_> = (builds.into_iter())
                .map(|build| build.join().unwrap().map_err(|failure| failure.reason))
                .collect();
            raised.sort_unstable();
            assert_eq!(raised, expected, "{free} bytes free");
            let (entries, _) = fixture.registry.read().unwrap();
            assert_eq!(
                entries.iter().map(|entry| entry.budget).sum::<u64>(),
                budgets
            );
        }
    }

    /// bd-xpan4.1: free space is already smaller by what a build wrote.
    #[test]
    fn written_bytes_admit_a_second_build_that_fits_beside_the_rest_of_the_budget() {
        let fixture = Fixture::new();
        let running = build(600, 20 * GIB);
        let before = fixture.write_entries(vec![running.clone()]);
        // Admitted at 40 GiB free, it wrote 15: 25 are left, it may take 5
        // more, and the floor needs 10. That leaves 10.
        assert!(admit_on_device_1(&fixture, 10 * GIB, 25 * GIB, &[600]).is_err());
        let count = written(&running, 40 * GIB, 15 * GIB);
        fixture.registry.publish_written(&count).unwrap();
        let refused = admit_on_device_1(&fixture, 10 * GIB + 1, 25 * GIB, &[600]);
        assert_eq!(refused.err().unwrap().reason, "admission");
        assert_eq!(fixture.bytes(), before);
        admit_on_device_1(&fixture, 10 * GIB, 25 * GIB, &[600]).unwrap();

        let (entries, _) = fixture.registry.read().unwrap();
        assert_eq!(
            reservation_rows(&entries, Samples::from([(1, 25 * GIB)])),
            [BuildDiskReservation {
                free_bytes: 25 * GIB,
                reserved_bytes: 15 * GIB,
                floor_bytes: 10 * GIB,
                written_bytes: 15 * GIB,
            }]
        );
        // Workers of other versions share the ledger. It stays as it was.
        let ledger: serde_json::Value = serde_json::from_slice(&fixture.bytes()).unwrap();
        assert_eq!(
            ledger["entries"],
            serde_json::to_value([running, build(500, 10 * GIB)]).unwrap()
        );
        assert!(ledger["entries"][0].get("written").is_none());
    }

    #[test]
    fn only_a_current_count_of_the_same_build_reduces_its_charge() {
        let fixture = Fixture::new();
        let running = build(600, 20 * GIB);
        fixture.write_entries(vec![running.clone()]);
        let credit = |free: u64| {
            let (entries, _) = fixture.registry.read().unwrap();
            let (floor, reserved, written) = reserved_on_device(&entries, 1, free);
            assert_eq!(floor, 10 * GIB);
            assert_eq!(reserved + written, u128::from(20 * GIB));
            u64::try_from(written).unwrap()
        };
        assert_eq!(credit(25 * GIB), 0);
        let good = written(&running, 60 * GIB, 15 * GIB);
        let aged = |seconds: u64| Written {
            counted_at_ns: good.counted_at_ns - seconds * 1_000_000_000,
            ..good.clone()
        };
        let free = |at_admission: u64, at_count: u64| Written {
            free_at_admission: at_admission * GIB,
            free_at_count: at_count * GIB,
            ..good.clone()
        };
        for (count, expected, why) in [
            (good.clone(), 15, "current"),
            (written(&running, 60 * GIB, 25 * GIB), 20, "over budget"),
            // Hard links and clones never took their size from the device.
            (free(35, 35), 10, "device lost less"),
            (free(25, 25), 0, "device lost nothing"),
            (free(20, 20), 0, "device gained"),
            // Other programs took 20 GiB. That hides a deletion from the loss
            // since admission, but not from the gain since the count.
            (free(60, 25), 15, "nothing deleted since"),
            (free(60, 20), 10, "5 GiB deleted since"),
            (free(60, 9), 0, "all deleted since"),
            (free(32, 20), 7, "both bounds"),
            (aged(30), 15, "after a long pause"),
            (aged(61), 0, "expired"),
            (
                Written {
                    counted_at_ns: u64::MAX,
                    ..good.clone()
                },
                0,
                "from the future",
            ),
            (
                Written {
                    leader_start: "earlier owner of the number".into(),
                    ..good.clone()
                },
                0,
                "another process",
            ),
            (
                Written {
                    boot: OTHER_BOOT.into(),
                    ..good.clone()
                },
                0,
                "another boot",
            ),
            (
                Written {
                    device: 2,
                    ..good.clone()
                },
                0,
                "another device",
            ),
        ] {
            fixture.registry.publish_written(&count).unwrap();
            assert_eq!(credit(25 * GIB), expected * GIB, "{why}");
        }

        let path = fixture.registry.root.join("written-600");
        let valid = serde_json::to_vec(&good).unwrap();
        for (bytes, mode) in [
            (&valid[..valid.len() - 1], 0o600),
            (&b""[..], 0o600),
            (&valid[..], 0o644),
        ] {
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(credit(25 * GIB), 0, "{} bytes, {mode:o}", bytes.len());
        }
        fixture.registry.publish_written(&good).unwrap();
        assert_eq!(credit(25 * GIB), 15 * GIB);
        fs::rename(&path, fixture.root.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(fixture.root.join("elsewhere"), &path).unwrap();
        assert_eq!(credit(25 * GIB), 0);

        // Which of two filesystems the bytes went to is not known.
        let both = request(20 * GIB, 10 * GIB, &[1, 2]);
        let admission = |devices: &[u64]| Admission {
            free: devices.iter().map(|device| (*device, 60 * GIB)).collect(),
            floors: Samples::new(),
            sampled_at: Instant::now(),
        };
        assert!(Written::new(&both, &admission(&[1, 2])).is_none());
        let one = request(20 * GIB, 10 * GIB, &[1]);
        assert!(Written::new(&one, &admission(&[1])).is_some());
        let mut entry = Entry::from(&both);
        entry.group = 601;
        fixture.write_entries(vec![entry.clone()]);
        let count = written(&entry, 60 * GIB, 15 * GIB);
        fixture.registry.publish_written(&count).unwrap();
        assert_eq!(credit(25 * GIB), 0);
    }

    #[test]
    fn a_dead_build_loses_its_charge_and_its_count_together() {
        let fixture = Fixture::new();
        let (dead, live) = (build(600, 20 * GIB), build(700, 20 * GIB));
        fixture.write_entries(vec![dead.clone(), live.clone()]);
        for entry in [&dead, &live] {
            let count = written(entry, 60 * GIB, 5 * GIB);
            fixture.registry.publish_written(&count).unwrap();
        }
        // 50 free: the live build may write 15 more, and the floor is 10.
        admit_on_device_1(&fixture, 25 * GIB, 50 * GIB, &[700]).unwrap();
        let (entries, _) = fixture.registry.read().unwrap();
        let groups: Vec<_> = entries.iter().map(|entry| entry.group).collect();
        assert_eq!(groups, [700, 500]);
        assert!(!fixture.registry.root.join("written-600").exists());
        assert!(fixture.registry.root.join("written-700").exists());
    }

    /// Two builds write, delete and publish while others are admitted. No
    /// admission may count on space that either of them can still take.
    #[test]
    fn admissions_beside_publishing_builds_always_leave_room_for_every_budget() {
        use std::sync::{Arc, Mutex, atomic::AtomicBool};
        const START: u64 = 100 * GIB;
        const BUDGET: u64 = 30 * GIB;
        let fixture = Fixture::new();
        let builds = [build(600, BUDGET), build(700, BUDGET)];
        // What each build occupies. Nothing else uses the device.
        let occupied = Arc::new(Mutex::new([0u64; 2]));
        let done = Arc::new(AtomicBool::new(false));
        let publishers: Vec<_> = (0..2)
            .map(|index| {
                let registry =
                    Registry::at(fixture.registry.root.clone(), Duration::from_secs(300)).unwrap();
                let entry = builds[index].clone();
                let (occupied, done) = (Arc::clone(&occupied), Arc::clone(&done));
                std::thread::spawn(move || {
                    for step in 0u64.. {
                        if done.load(Ordering::Relaxed) {
                            break;
                        }
                        let now = (step * 7 + index as u64 * 11) % 31 * GIB;
                        let free_at_count = {
                            let mut occupied = occupied.lock().unwrap();
                            occupied[index] = now;
                            START - occupied[0] - occupied[1]
                        };
                        let count = Written {
                            free_at_count,
                            ..written(&entry, START, now)
                        };
                        registry.publish_written(&count).unwrap();
                    }
                })
            })
            .collect();
        let (mut admitted, mut only_with_credit) = (0, 0);
        for attempt in 0..400u64 {
            fixture.write_entries(builds.to_vec());
            let budget = (1 + attempt % 40) * GIB;
            let mut seen = [0; 2];
            let outcome = fixture.registry.admit_with(
                &request(budget, 10 * GIB, &[1]),
                &mut || {
                    seen = *occupied.lock().unwrap();
                    let free = START - seen[0] - seen[1];
                    Ok((Samples::from([(1, free)]), Instant::now()))
                },
                &mut || Ok(()),
                |_| Ok(census(&[600, 700])),
            );
            let (entries, _) = fixture.registry.read().unwrap();
            assert_eq!(entries.len(), 2 + usize::from(outcome.is_ok()));
            if outcome.is_ok() {
                let free = START - seen[0] - seen[1];
                let may_still_write = 2 * BUDGET - seen[0] - seen[1] + budget;
                assert!(may_still_write + 10 * GIB <= free, "{seen:?} {budget}");
                admitted += 1;
                only_with_credit += u32::from(2 * BUDGET + budget + 10 * GIB > free);
            }
        }
        done.store(true, Ordering::Relaxed);
        for publisher in publishers {
            publisher.join().unwrap();
        }
        assert!(only_with_credit > 0, "{admitted} admitted, none by credit");
    }

    #[test]
    fn malformed_cpu_accounting_never_becomes_free_capacity() {
        for (slots, capacity) in [
            (Some(0), Some(4)),
            (Some(1), Some(0)),
            (Some(1), None),
            (None, Some(4)),
        ] {
            let fixture = Fixture::new();
            let mut entry = Entry::from(&request(GIB, 0, &[1]));
            entry.cpu_slots = slots;
            entry.cpu_capacity = capacity;
            let before = fixture.write_entries(vec![entry]);
            assert!(
                fixture
                    .registry
                    .admit_with(
                        &cpu_request(1, 4, &[1]),
                        &mut || panic!("invalid ledger must refuse before probing"),
                        &mut || Ok(()),
                        |_| panic!("invalid ledger cannot authorize reclaim"),
                    )
                    .is_err()
            );
            assert_eq!(fixture.bytes(), before);
        }
        let fixture = Fixture::new();
        let failure = fixture
            .registry
            .admit_with(
                &cpu_request(5, 4, &[1]),
                &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[500])),
            )
            .err()
            .unwrap();
        assert_eq!(failure.reason, "capacity_busy");
        assert_eq!(failure.cpu.unwrap().reserved_slots, 0);
        assert!(!fixture.registry.root.join("ledger.json").exists());
    }

    #[test]
    fn legacy_requests_preserve_cpu_evidence_without_activating_cpu_admission() {
        let fixture = Fixture::new();
        let previous = Entry::from(&cpu_request(4, 4, &[2]));
        fixture.write_entries(vec![previous]);
        fixture
            .registry
            .admit_with(
                &request(GIB, 0, &[1]),
                &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| panic!("legacy requests retain their disk-only admission policy"),
            )
            .unwrap();
        let (entries, _) = fixture.registry.read().unwrap();
        assert_eq!(entries[0].cpu_slots, Some(4));
        assert_eq!(entries[0].cpu_capacity, Some(4));
        assert_eq!(entries[1].cpu_slots, None);
        assert_eq!(entries[1].cpu_capacity, None);
    }

    #[test]
    fn capacity_covers_all_records_without_census_or_unproved_retirement() {
        let fixture = Fixture::new();
        let mut previous = Entry::from(&request(7 * GIB, 10 * GIB, &[1]));
        previous.boot = OTHER_BOOT.into();
        previous
            .extra
            .insert("retained_evidence".into(), serde_json::json!("keep"));
        fixture.write_entries(vec![previous]);
        let sampled_at = Instant::now();
        let admission = fixture
            .registry
            .admit_with(
                &request(4 * GIB, 2 * GIB, &[1]),
                &mut || Ok((BTreeMap::from([(1, 21 * GIB)]), sampled_at)),
                &mut || Ok(()),
                |_| panic!("ample capacity must not census the host"),
            )
            .unwrap();
        assert_eq!(admission.free, BTreeMap::from([(1, 21 * GIB)]));
        assert_eq!(admission.floors, BTreeMap::from([(1, 10 * GIB)]));
        assert_eq!(
            admission.sampled_at, sampled_at,
            "publication must not invent a fresh sample"
        );
        let (entries, _) = fixture.registry.read().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].boot, OTHER_BOOT);
        assert_eq!(entries[0].extra["retained_evidence"], "keep");
        assert_eq!(entries[1].floor, 2 * GIB);
    }

    #[test]
    fn each_output_volume_reserves_all_budgets_and_the_largest_protected_floor() {
        let fixture = Fixture::new();
        let other = Entry::from(&request(5 * GIB, 11 * GIB, &[2]));
        fixture.write_entries(vec![other]);
        let admission = fixture
            .registry
            .admit_with(
                &request(3 * GIB, 2 * GIB, &[1, 2]),
                &mut || {
                    Ok((
                        BTreeMap::from([(1, 5 * GIB), (2, 19 * GIB)]),
                        Instant::now(),
                    ))
                },
                &mut || Ok(()),
                |_| panic!("exactly sufficient headroom must admit without reclaim"),
            )
            .unwrap();
        assert_eq!(
            admission.floors,
            BTreeMap::from([(1, 2 * GIB), (2, 11 * GIB)])
        );
        let (entries, _) = fixture.registry.read().unwrap();
        assert_eq!(entries.last().unwrap().devices, vec![1, 2]);
    }

    #[test]
    fn cold_budget_is_never_replaced_with_a_flat_slot_allowance() {
        let fixture = Fixture::new();
        let failure = fixture
            .registry
            .admit_with(
                &request(30 * GIB, 10 * GIB, &[1]),
                &mut || Ok((BTreeMap::from([(1, 33 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(Snapshot::new()),
            )
            .err()
            .unwrap();
        assert_eq!(failure.reason, "admission");
        assert_eq!(failure.free, 33 * GIB);
        assert!(!fixture.registry.root.join("ledger.json").exists());
        let admission = fixture
            .registry
            .admit_with(
                &request(4 * GIB, 10 * GIB, &[1]),
                &mut || Ok((BTreeMap::from([(1, 33 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| panic!("smaller independently selected budget already fits"),
            )
            .unwrap();
        assert_eq!(admission.floors[&1], 10 * GIB);
    }

    #[test]
    fn reclaim_requires_complete_census_and_resamples_before_admission() {
        let fixture = Fixture::new();
        let mut old_boot = Entry::from(&request(7 * GIB, 10 * GIB, &[1]));
        old_boot.boot = OTHER_BOOT.into();
        let mut dead = Entry::from(&request(7 * GIB, 10 * GIB, &[1]));
        dead.group = 600;
        fixture.write_entries(vec![old_boot, dead]);
        let first = Instant::now();
        let second = first + Duration::from_millis(1);
        let mut samples = [
            (BTreeMap::from([(1, 5 * GIB)]), first),
            (BTreeMap::from([(1, 6 * GIB)]), second),
        ]
        .into_iter();
        let mut censuses = 0;
        let admission = fixture
            .registry
            .admit_with(
                &request(4 * GIB, 2 * GIB, &[1]),
                &mut || Ok(samples.next().unwrap()),
                &mut || Ok(()),
                |_| {
                    censuses += 1;
                    Ok(census(&[500]))
                },
            )
            .unwrap();
        assert_eq!(censuses, 1);
        assert_eq!(admission.free[&1], 6 * GIB);
        assert_eq!(admission.sampled_at, second);
        let (entries, _) = fixture.registry.read().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].leader_start, "new-owner");
    }

    #[test]
    fn live_members_keep_old_reservation_despite_replaced_or_zombie_leader() {
        for leader_state in ['S', 'Z'] {
            let fixture = Fixture::new();
            let mut old = Entry::from(&request(7 * GIB, 10 * GIB, &[1]));
            old.leader_start = "old-owner".into();
            let before = fixture.write_entries(vec![old]);
            let mut snapshot = BTreeMap::from([(500, record(500, leader_state))]);
            snapshot.insert(
                501,
                ProcessRecord {
                    pid: 501,
                    ..record(500, 'S')
                },
            );
            let failure = fixture
                .registry
                .admit_with(
                    &request(4 * GIB, 2 * GIB, &[1]),
                    &mut || Ok((BTreeMap::from([(1, 20 * GIB)]), Instant::now())),
                    &mut || Ok(()),
                    |_| Ok(snapshot.clone()),
                )
                .err()
                .unwrap();
            assert_eq!(failure.reason, "admission");
            assert_eq!(fixture.bytes(), before);
        }
    }

    #[test]
    fn unknown_census_and_changed_filesystem_preserve_the_original_ledger() {
        for change_device in [false, true] {
            let fixture = Fixture::new();
            let before =
                fixture.write_entries(vec![Entry::from(&request(7 * GIB, 10 * GIB, &[1]))]);
            let mut samples = 0;
            let failure = fixture
                .registry
                .admit_with(
                    &request(4 * GIB, 2 * GIB, &[1]),
                    &mut || {
                        samples += 1;
                        Ok((
                            BTreeMap::from([(if samples == 1 { 1 } else { 2 }, 6 * GIB)]),
                            Instant::now(),
                        ))
                    },
                    &mut || Ok(()),
                    |_| {
                        if change_device {
                            Ok(Snapshot::new())
                        } else {
                            Err(Failure::unavailable("census unavailable"))
                        }
                    },
                )
                .err()
                .unwrap();
            assert_eq!(failure.reason, "monitor_unavailable");
            assert_eq!(samples, if change_device { 2 } else { 1 });
            assert_eq!(fixture.bytes(), before);
        }
    }

    #[test]
    fn overflowing_budget_sum_never_appears_to_fit() {
        let fixture = Fixture::new();
        let reservation = request(i64::MAX as u64, i64::MAX as u64, &[1]);
        let before =
            fixture.write_entries(vec![Entry::from(&reservation), Entry::from(&reservation)]);
        let failure = fixture
            .registry
            .admit_with(
                &reservation,
                &mut || Ok((BTreeMap::from([(1, u64::MAX)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[500])),
            )
            .err()
            .unwrap();
        assert_eq!(failure.reason, "admission");
        assert_eq!(fixture.bytes(), before);
    }

    #[test]
    fn full_live_ledger_never_publishes_an_unreadable_extra_record() {
        let fixture = Fixture::new();
        let reservation = request(1, 0, &[1]);
        let before = fixture.write_entries(vec![Entry::from(&reservation); MAX_RESERVATIONS]);
        let failure = fixture
            .registry
            .admit_with(
                &reservation,
                &mut || Ok((BTreeMap::from([(1, GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[500])),
            )
            .err()
            .unwrap();
        assert_eq!(failure.reason, "monitor_unavailable");
        assert!(failure.detail.contains("reservation limit"));
        assert_eq!(fixture.bytes(), before);
    }

    #[test]
    fn invalid_shared_ledger_never_becomes_an_empty_ledger() {
        let valid = serde_json::to_value(Ledger {
            version: 1,
            entries: vec![Entry::from(&request(1, 0, &[1]))],
        })
        .unwrap();
        let mut variants = vec![b"corrupt".to_vec(), vec![b' '; MAX_LEDGER_BYTES + 1]];
        for (field, invalid) in [
            ("boot", serde_json::json!("not-a-boot")),
            ("group", serde_json::json!(1)),
            ("group", serde_json::json!(-1)),
            ("budget", serde_json::json!(true)),
            ("budget", serde_json::json!(0)),
            ("floor", serde_json::json!(-1)),
            ("leader_start", serde_json::json!("")),
            ("devices", serde_json::json!([])),
            ("devices", serde_json::json!([true])),
            ("devices", serde_json::json!([-1])),
        ] {
            let mut value = valid.clone();
            value["entries"][0][field] = invalid;
            variants.push(serde_json::to_vec(&value).unwrap());
        }
        for version in [
            serde_json::json!(2),
            serde_json::json!(true),
            serde_json::Value::Null,
        ] {
            let mut value = valid.clone();
            value["version"] = version;
            variants.push(serde_json::to_vec(&value).unwrap());
        }
        for bytes in variants {
            let fixture = Fixture::new();
            fixture.write_bytes(&bytes);
            let failure = fixture
                .registry
                .admit_with(
                    &request(1, 0, &[1]),
                    &mut || panic!("invalid ledger cannot reach a capacity sample"),
                    &mut || Ok(()),
                    |_| panic!("invalid ledger cannot retire reservations"),
                )
                .err()
                .unwrap();
            assert_eq!(failure.reason, "monitor_unavailable");
            assert_eq!(fixture.bytes(), bytes);
        }
    }

    /// The ledger is not synced, so a crash may leave it empty or full of
    /// zeros. That must not stop every build after the reboot.
    #[test]
    fn a_ledger_that_a_crash_left_unreadable_counts_as_empty_after_the_reboot() {
        let admit = |fixture: &Fixture| {
            fixture.registry.admit_with(
                &request(GIB, 0, &[1]),
                &mut || Ok((Samples::from([(1, 2 * GIB)]), Instant::now())),
                &mut || Ok(()),
                |_| Ok(census(&[500, 600])),
            )
        };
        let written_long_ago = |fixture: &Fixture| {
            File::options()
                .write(true)
                .open(fixture.registry.root.join("ledger.json"))
                .unwrap()
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(86_400))
                .unwrap();
        };
        for torn in [Vec::new(), vec![0; 300], b"{\"version\":1,\"entr".to_vec()] {
            let fixture = Fixture::new();
            fixture.write_bytes(&torn);
            // Nothing in this boot leaves it like that, so it is refused.
            assert_eq!(admit(&fixture).err().unwrap().reason, "monitor_unavailable");
            assert_eq!(fixture.bytes(), torn);
            written_long_ago(&fixture);
            admit(&fixture).unwrap();
            let (entries, _) = fixture.registry.read().unwrap();
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].group, 500);
        }

        // A readable ledger keeps its live entries, however old it is, and a
        // version this program does not know stays refused.
        let fixture = Fixture::new();
        let mut other = request(2 * GIB, 0, &[1]);
        other.group = 600;
        fixture.write_entries(vec![Entry::from(&other)]);
        written_long_ago(&fixture);
        assert_eq!(admit(&fixture).err().unwrap().reason, "admission");
        fixture.write_bytes(br#"{"version":2,"entries":[]}"#);
        written_long_ago(&fixture);
        assert_eq!(admit(&fixture).err().unwrap().reason, "monitor_unavailable");
    }

    #[test]
    fn lock_contention_obeys_deadline_without_sampling_or_replacing_the_ledger() {
        let mut fixture = Fixture::new();
        let before = fixture.write_entries(vec![]);
        let held = fixture.registry.locked(&mut || Ok(())).unwrap();
        fixture.registry.lock_timeout = Duration::from_millis(30);
        let failure = fixture
            .registry
            .admit_with(
                &request(1, 0, &[1]),
                &mut || panic!("unacquired lock must not sample capacity"),
                &mut || Ok(()),
                |_| panic!("unacquired lock must not census processes"),
            )
            .err()
            .unwrap();
        assert!(failure.detail.contains("lock deadline"));
        assert_eq!(fixture.bytes(), before);
        drop(held);
        // A sibling test's fork can keep the dropped lock until its exec.
        fixture.registry.lock_timeout = Duration::from_secs(5);
        fixture
            .registry
            .admit_with(
                &request(1, 0, &[1]),
                &mut || Ok((BTreeMap::from([(1, 1)]), Instant::now())),
                &mut || Ok(()),
                |_| panic!("zero floor and exact budget fit"),
            )
            .unwrap();
    }

    #[test]
    fn replaced_registry_lock_or_ledger_never_accepts_admission() {
        for replacement in ["root", "lock", "ledger"] {
            let fixture = Fixture::new();
            fixture.write_entries(vec![]);
            let mut replaced = false;
            let failure = fixture
                .registry
                .admit_with(
                    &request(1, 0, &[1]),
                    &mut || {
                        let path = match replacement {
                            "root" => fixture.registry.root.clone(),
                            "lock" => fixture.registry.root.join("lock"),
                            _ => fixture.registry.root.join("ledger.json"),
                        };
                        fs::rename(&path, fixture.root.join("retained-original")).unwrap();
                        if replacement == "root" {
                            fs::create_dir(&path).unwrap();
                            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
                        } else {
                            fs::write(&path, b"replacement evidence").unwrap();
                            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
                        }
                        replaced = true;
                        Ok((BTreeMap::from([(1, 1)]), Instant::now()))
                    },
                    &mut || Ok(()),
                    |_| panic!("capacity fits"),
                )
                .err()
                .unwrap();
            assert!(replaced);
            assert_eq!(failure.reason, "monitor_unavailable");
            if replacement == "root" {
                assert_eq!(fs::read_dir(&fixture.registry.root).unwrap().count(), 0);
            } else {
                let name = if replacement == "lock" {
                    "lock"
                } else {
                    "ledger.json"
                };
                assert_eq!(
                    fs::read(fixture.registry.root.join(name)).unwrap(),
                    b"replacement evidence"
                );
            }
        }
    }

    #[test]
    fn unsafe_accounting_entries_are_refused_without_mutating_aliases() {
        for name in ["lock", "ledger.json"] {
            for kind in ["symlink", "hardlink", "fifo", "public"] {
                let fixture = Fixture::new();
                let victim = fixture.root.join("unrelated");
                fs::write(&victim, b"keep unrelated bytes").unwrap();
                fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
                let path = fixture.registry.root.join(name);
                match kind {
                    "symlink" => symlink(&victim, &path).unwrap(),
                    "hardlink" => fs::hard_link(&victim, &path).unwrap(),
                    #[cfg(not(target_vendor = "apple"))]
                    "fifo" => rustix::fs::mknodat(
                        rustix::fs::CWD,
                        &path,
                        FileType::Fifo,
                        Mode::from_raw_mode(0o600),
                        0,
                    )
                    .unwrap(),
                    // rustix has no mknodat on Apple targets: make the same
                    // FIFO with the native utility.
                    #[cfg(target_vendor = "apple")]
                    "fifo" => assert!(
                        std::process::Command::new("/usr/bin/mkfifo")
                            .args(["-m", "600"])
                            .arg(&path)
                            .status()
                            .unwrap()
                            .success()
                    ),
                    _ => {
                        fs::write(&path, b"private protocol is unavailable").unwrap();
                        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
                    }
                }
                let failure = fixture
                    .registry
                    .admit_with(
                        &request(1, 0, &[1]),
                        &mut || panic!("unsafe accounting cannot reach capacity sample"),
                        &mut || Ok(()),
                        |_| panic!("unsafe accounting cannot retire reservations"),
                    )
                    .err()
                    .unwrap();
                assert_eq!(failure.reason, "monitor_unavailable", "{name}:{kind}");
                assert_eq!(fs::read(&victim).unwrap(), b"keep unrelated bytes");
            }
        }
    }

    #[test]
    fn private_registry_root_never_follows_a_symlink_or_accepts_writable_modes() {
        for kind in ["symlink", "public"] {
            let fixture = Fixture::new();
            let candidate = fixture.root.join("candidate");
            if kind == "symlink" {
                symlink(&fixture.registry.root, &candidate).unwrap();
            } else {
                fs::create_dir(&candidate).unwrap();
                fs::set_permissions(&candidate, fs::Permissions::from_mode(0o770)).unwrap();
            }
            assert!(Registry::at(candidate, Duration::from_millis(10)).is_err());
            assert_eq!(fs::read_dir(&fixture.registry.root).unwrap().count(), 0);
        }
    }

    #[test]
    fn kernel_record_parser_binds_pid_and_uses_the_last_command_parenthesis() {
        let mut fields = vec!["0"; 20];
        fields[0] = "S";
        fields[1] = "123";
        fields[2] = "456";
        fields[19] = "789";
        let data = format!("457 (worker ) strange ( name) {}\n", fields.join(" "));
        let parsed = parse_linux_process(&data, 457).unwrap();
        assert_eq!(parsed.parent, 123);
        assert_eq!(parsed.group, 456);
        assert_eq!(parsed.start.as_deref(), Some("789"));
        assert!(parsed.is_alive());
        assert!(parse_linux_process(&data, 458).is_err());
        for state in ["?", "SS", "", "-1"] {
            fields[0] = state;
            assert!(
                parse_linux_process(&format!("457 (worker) {}", fields.join(" ")), 457).is_err()
            );
        }
        assert!(parse_linux_process("457 (worker) S 1", 457).is_err());
    }

    #[cfg(target_os = "linux")]
    struct Child(std::process::Child);

    #[cfg(target_os = "linux")]
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_memory_that_the_kernel_cannot_drop_counts_for_a_process() {
        // The `rustc` of bd-4uo9p on hetzner2.
        let status = "Name:\trustc\nPid:\t457\nVmHWM:\t18838948 kB\n\
                      VmRSS:\t18755148 kB\nRssAnon:\t18609832 kB\nRssFile:\t  145316 kB\n\
                      RssShmem:\t       0 kB\nVmSwap:\t 5801444 kB\n";
        assert_eq!(
            private_memory(status),
            Some((18_609_832 + 5_801_444) * 1024)
        );
        let no_swap = status.split("VmSwap:").next().unwrap();
        assert_eq!(private_memory(no_swap), Some(18_609_832 * 1024));
        // A kernel thread, or a process that has just ended, has no memory.
        assert_eq!(private_memory("Name:\tkworker\nPid:\t9\n"), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_census_observes_live_child_and_ticks_progress_heartbeat() {
        let mut child = Child(
            std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap(),
        );
        let mut heartbeats = 0;
        let snapshot = process_snapshot(&mut || {
            heartbeats += 1;
            Ok(())
        })
        .unwrap();
        assert!(snapshot[&child.0.id()].is_alive());
        assert_eq!(snapshot[&child.0.id()].parent, std::process::id());
        assert!(snapshot.contains_key(&std::process::id()));
        assert!(heartbeats >= snapshot.len());
        assert!(child.0.try_wait().unwrap().is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exited_procfs_descriptor_is_absent_but_permission_failure_is_unknown() {
        let mut child = Child(
            std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap(),
        );
        let descriptor = File::open(format!("/proc/{}/stat", child.0.id())).unwrap();
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        let failure = read_record_bytes(descriptor).unwrap_err();
        assert!(process_disappeared(&failure));
        struct Denied;
        impl io::Read for Denied {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(io::Error::from_raw_os_error(Errno::ACCESS.raw_os_error()))
            }
        }
        let failure = read_record_bytes(Denied).unwrap_err();
        assert!(!process_disappeared(&failure));
        assert_eq!(failure.reason, "monitor_unavailable");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rejected_record_is_read_again_and_a_second_rejection_names_it() {
        let path = Path::new("/proc/457/stat");
        let mut fields = vec!["0"; 20];
        fields[0] = "S";
        fields[1] = "1";
        fields[2] = "457";
        fields[19] = "789";
        let valid = format!("457 (worker) {}\n", fields.join(" "));
        let garbage = "457 (worker) S 1";
        let replay = |reads: Vec<io::Result<String>>| {
            let mut reads = reads.into_iter();
            let mut opens = 0;
            let result = read_process_from(path, 457, || {
                opens += 1;
                reads.next().unwrap().map(io::Cursor::new)
            });
            (result, opens)
        };
        let gone = || -> io::Result<String> { Err(io::Error::from(io::ErrorKind::NotFound)) };

        let (record, opens) = replay(vec![Ok(valid.clone())]);
        assert_eq!((record.unwrap().group, opens), (457, 1));

        // The process exited between the reads: churn, not a failed census.
        let (vanished, opens) = replay(vec![Ok(garbage.into()), gone()]);
        assert!(process_disappeared(&vanished.unwrap_err()));
        assert_eq!(opens, 2);

        let (reread, opens) = replay(vec![Ok(String::new()), Ok(valid)]);
        assert_eq!((reread.unwrap().start.as_deref(), opens), (Some("789"), 2));

        let (rejected, opens) = replay(vec![Ok(garbage.into()), Ok(garbage.into())]);
        let rejected = rejected.unwrap_err();
        assert_eq!((rejected.reason, opens), ("monitor_unavailable", 2));
        assert_eq!(
            rejected.detail,
            "incomplete kernel process record at /proc/457/stat on two reads \
             (16 bytes: \"457 (worker) S 1\")"
        );

        let (empty, _) = replay(vec![Ok(String::new()), Ok(String::new())]);
        assert!(empty.unwrap_err().detail.ends_with("(0 bytes: \"\")"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn writer_signal_requires_current_birth_and_membership_and_uses_owned_pidfd() {
        const OWNED_GROUP_FIXTURE: &str = "RCH_PIDFD_UNIT_TEST_OWNED_GROUP";
        if std::env::var_os(OWNED_GROUP_FIXTURE).as_deref() != Some(std::ffi::OsStr::new("1")) {
            // A test runner may itself belong to reserved group 1. Give this
            // real signalling fixture the same owned group as the supervisor,
            // without changing any other concurrently running test's group.
            use std::os::unix::process::CommandExt as _;
            let current = std::thread::current();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", current.name().unwrap(), "--nocapture"])
                .env(OWNED_GROUP_FIXTURE, "1")
                .process_group(0)
                .status()
                .unwrap();
            assert!(status.success(), "owned process-group fixture failed");
            return;
        }
        assert_eq!(
            rustix::process::getpgrp().as_raw_nonzero().get() as u32,
            std::process::id(),
        );
        let mut child = Child(
            std::process::Command::new("/bin/sleep")
                .arg("30")
                .spawn()
                .unwrap(),
        );
        let group = rustix::process::getpgrp().as_raw_nonzero().get() as u32;
        let actual = read_process(
            &PathBuf::from(format!("/proc/{}/stat", child.0.id())),
            child.0.id(),
        )
        .unwrap();
        let mut stale = actual.clone();
        stale.start = Some("stale birth".into());
        kill_descendant(&stale, group).unwrap();
        assert!(child.0.try_wait().unwrap().is_none());
        assert!(kill_descendant(&actual, group.saturating_add(1)).is_err());
        assert!(child.0.try_wait().unwrap().is_none());
        kill_descendant(&actual, group).unwrap();
        use std::os::unix::process::ExitStatusExt as _;
        assert_eq!(child.0.wait().unwrap().signal(), Some(9));
    }
}
