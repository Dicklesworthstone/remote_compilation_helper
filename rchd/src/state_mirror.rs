//! Copies on disk of the daemon state that lives in the runtime directory or
//! in the user's cache folder.
//!
//! Unless `--history-file` says otherwise, the build history, the ownership
//! snapshot, the learned footprints and the live-checkout fences sit beside the
//! socket. On Linux that is usually `$XDG_RUNTIME_DIR`, a RAM disk: a reboot
//! erased the record of every remote build this host owns and weeks of
//! measured disk use. Without that variable, as on every Mac, it is the cache
//! folder, which cleanup tools empty because a cache can be made again
//! (bd-c4chd). A daemon that runs at that moment writes its files again
//! itself; the copies are for one that does not.
//!
//! The live files stay where they are. Every admission and release waits until
//! its ownership snapshot is synced, and a loaded disk can hold one sync for
//! seconds or longer. A separate thread copies changed files to the state
//! directory instead, so nothing in the daemon waits for that disk. A start
//! puts back the files that are missing beside the socket. After a graceful
//! stop the copies are complete; after a power loss they can be one interval
//! old, which recovery treats like any other owner whose client is gone.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;
use tracing::{debug, info, warn};

/// How often a changed ownership snapshot, history or fence file is copied.
const INTERVAL: Duration = Duration::from_secs(30);
/// The footprint book is several megabytes and only changes budgets.
const FOOTPRINT_INTERVAL: Duration = Duration::from_secs(600);

/// Every durable file beside the history log, by its extension on that path.
const FILES: [(&str, Duration); 4] = [
    ("ownership.json", INTERVAL),
    ("jsonl", INTERVAL),
    ("live_checkouts.json", INTERVAL),
    ("footprints.json", FOOTPRINT_INTERVAL),
];

/// Where the copies for the daemon on `socket` belong, or `None` when its
/// files already sit in a directory that survives reboots and cache cleaners.
///
/// Each socket has its own directory, because daemons on different sockets
/// must never read each other's ownership.
pub fn directory(
    socket: &Path,
    runtime_directory: Option<&Path>,
    cache_directory: Option<&Path>,
    state_root: &Path,
) -> Option<PathBuf> {
    let volatile = socket.starts_with("/run")
        || [runtime_directory, cache_directory]
            .into_iter()
            .flatten()
            .any(|folder| !folder.as_os_str().is_empty() && socket.starts_with(folder));
    // The spelling systemd uses for paths: distinct sockets stay distinct.
    let name: String = socket
        .to_str()?
        .trim_start_matches('/')
        .chars()
        .map(|character| match character {
            '/' => "-".to_owned(),
            '-' => "\\x2d".to_owned(),
            '\\' => "\\x5c".to_owned(),
            other => other.to_string(),
        })
        .collect();
    (volatile && !name.is_empty()).then(|| state_root.join("daemon").join(name))
}

/// Put back each state file that is missing beside `history_path`. A file that
/// is there always wins: it is at least as new as its copy.
///
/// The daemon must still start when a copy cannot be read, as it did when
/// there were no copies at all.
pub fn restore_missing(history_path: &Path, mirror: &Path) {
    for (extension, _) in FILES {
        let live = history_path.with_extension(extension);
        if fs::symlink_metadata(&live).is_ok() {
            continue;
        }
        let Some(copy) = copy_path(&live, mirror) else {
            continue;
        };
        match copy_file(&copy, &live) {
            Ok(bytes) => info!(
                file = %live.display(),
                copy = %copy.display(),
                bytes,
                "Restored daemon state that was missing beside the socket"
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => warn!(
                file = %live.display(),
                copy = %copy.display(),
                %error,
                "Could not restore daemon state; starting without it"
            ),
        }
    }
}

fn copy_path(live: &Path, mirror: &Path) -> Option<PathBuf> {
    Some(mirror.join(live.file_name()?))
}

/// Replace `target` with the contents of `source`: a crash leaves the old or
/// the new file, never a part of one.
fn copy_file(source: &Path, target: &Path) -> io::Result<u64> {
    let bytes = fs::read(source)?;
    let parent = target
        .parent()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)?;
    let mut staged = target.as_os_str().to_owned();
    staged.push(".copy");
    let staged = PathBuf::from(staged);
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&staged)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    fs::rename(&staged, target)?;
    File::open(parent)?.sync_all()?;
    Ok(bytes.len() as u64)
}

/// Identifies one version of a file: snapshots are replaced by rename, the
/// history log is appended to.
type Version = (u64, u64, i64, i64);

struct MirroredFile {
    live: PathBuf,
    copy: PathBuf,
    every: Duration,
    checked: Option<Instant>,
    copied: Option<Version>,
    failing: bool,
}

impl MirroredFile {
    fn update(&mut self, last: bool) {
        if !last && self.checked.is_some_and(|at| at.elapsed() < self.every) {
            return;
        }
        self.checked = Some(Instant::now());
        // Taken before the contents, so a change in between is copied again.
        let version = match fs::metadata(&self.live) {
            Ok(meta) => (meta.ino(), meta.len(), meta.mtime(), meta.mtime_nsec()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return,
            Err(error) => return self.failed(&error),
        };
        if self.copied == Some(version) {
            return;
        }
        let started = Instant::now();
        match copy_file(&self.live, &self.copy) {
            Ok(bytes) => {
                self.copied = Some(version);
                if std::mem::take(&mut self.failing) {
                    info!(copy = %self.copy.display(), "Daemon state is copied to disk again");
                }
                debug!(
                    copy = %self.copy.display(),
                    bytes,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "Copied daemon state to disk"
                );
            }
            Err(error) => self.failed(&error),
        }
    }

    /// Said once until it works again: a full disk stays full for hours.
    fn failed(&mut self, error: &io::Error) {
        if !std::mem::replace(&mut self.failing, true) {
            warn!(
                file = %self.live.display(),
                copy = %self.copy.display(),
                %error,
                "Cannot copy daemon state to disk; a reboot would lose changes since the last copy"
            );
        }
    }
}

/// The thread that keeps the copies current.
pub struct StateMirror {
    stop: mpsc::Sender<()>,
    finished: oneshot::Receiver<()>,
}

impl StateMirror {
    pub fn start(history_path: &Path, mirror: &Path) -> Option<Self> {
        match Self::start_every(history_path, mirror, None) {
            Ok(started) => {
                info!(
                    live = %history_path.display(),
                    copies = %mirror.display(),
                    "Copying daemon state to disk so that it survives a reboot"
                );
                Some(started)
            }
            Err(error) => {
                warn!(
                    live = %history_path.display(),
                    %error,
                    "Cannot start the thread that copies daemon state to disk; \
                     a reboot would lose it"
                );
                None
            }
        }
    }

    fn start_every(
        history_path: &Path,
        mirror: &Path,
        interval: Option<Duration>,
    ) -> io::Result<Self> {
        let mut files: Vec<MirroredFile> = FILES
            .iter()
            .filter_map(|(extension, every)| {
                let live = history_path.with_extension(extension);
                Some(MirroredFile {
                    copy: copy_path(&live, mirror)?,
                    live,
                    every: interval.unwrap_or(*every),
                    checked: None,
                    copied: None,
                    failing: false,
                })
            })
            .collect();
        let tick = interval.unwrap_or(INTERVAL);
        let (stop, stopped) = mpsc::channel();
        let (done, finished) = oneshot::channel();
        // Not a runtime task: a sync that hangs must not hold up the daemon's
        // other blocking work or the end of its runtime.
        std::thread::Builder::new()
            .name("rchd-state-mirror".into())
            .spawn(move || {
                loop {
                    for file in &mut files {
                        file.update(false);
                    }
                    if stopped.recv_timeout(tick) != Err(RecvTimeoutError::Timeout) {
                        break;
                    }
                }
                for file in &mut files {
                    file.update(true);
                }
                let _ = done.send(());
            })?;
        Ok(Self { stop, finished })
    }

    /// Copy what changed since the last pass and end the thread. Returns
    /// whether that finished within `limit`.
    pub async fn finish(self, limit: Duration) -> bool {
        let _ = self.stop.send(());
        matches!(tokio::time::timeout(limit, self.finished).await, Ok(Ok(())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const TICK: Duration = Duration::from_millis(20);
    const LIMIT: Duration = Duration::from_secs(60);

    struct Host {
        root: tempfile::TempDir,
        history: PathBuf,
        mirror: PathBuf,
    }

    impl Host {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let runtime = root.path().join("run");
            fs::create_dir(&runtime).unwrap();
            let socket = runtime.join("rch.sock");
            let state = root.path().join("state");
            let mirror = directory(&socket, Some(&runtime), None, &state).unwrap();
            Self {
                history: socket.with_extension("history.jsonl"),
                mirror,
                root,
            }
        }

        fn live(&self, extension: &str) -> PathBuf {
            self.history.with_extension(extension)
        }

        fn copy(&self, extension: &str) -> PathBuf {
            copy_path(&self.live(extension), &self.mirror).unwrap()
        }

        fn write_all(&self, text: &str) {
            for (extension, _) in FILES {
                fs::write(self.live(extension), format!("{extension} {text}")).unwrap();
            }
        }

        /// What a reboot does to a RAM disk.
        fn empty_runtime_directory(&self) {
            for (extension, _) in FILES {
                fs::remove_file(self.live(extension)).unwrap();
            }
        }

        fn start(&self) -> StateMirror {
            StateMirror::start_every(&self.history, &self.mirror, Some(TICK)).unwrap()
        }

        fn wait_for_copy(&self, extension: &str, text: &str) {
            let deadline = Instant::now() + LIMIT;
            while fs::read_to_string(self.copy(extension)).ok().as_deref() != Some(text) {
                assert!(Instant::now() < deadline, "{extension} was never copied");
                std::thread::sleep(TICK);
            }
        }
    }

    #[test]
    fn only_sockets_in_a_runtime_or_cache_directory_get_copies() {
        let state = Path::new("/home/me/.local/state/rch");
        let of = |socket: &str, runtime: Option<&str>| {
            directory(Path::new(socket), runtime.map(Path::new), None, state)
        };
        let expected = state.join("daemon/run-user-1000-rch.sock");
        assert_eq!(
            of("/run/user/1000/rch.sock", Some("/run/user/1000")),
            Some(expected.clone())
        );
        // A daemon started by a supervisor may not have the variable.
        assert_eq!(of("/run/user/1000/rch.sock", None), Some(expected));
        assert!(of("/custom/runtime/rch.sock", Some("/custom/runtime")).is_some());
        // On a Mac: a cache cleaner may empty this folder at any time.
        let cached = |socket: &str, cache: &str| {
            directory(Path::new(socket), None, Some(Path::new(cache)), state)
        };
        let caches = "/Users/me/Library/Caches";
        assert_eq!(
            cached("/Users/me/Library/Caches/rch/rch.sock", caches),
            Some(state.join("daemon/Users-me-Library-Caches-rch-rch.sock"))
        );
        for (socket, cache) in [
            ("/Users/me/Library/Caches-old/rch.sock", caches),
            ("/Users/me/rch/rch.sock", caches),
            ("/Users/me/rch/rch.sock", ""),
        ] {
            assert_eq!(cached(socket, cache), None, "{socket} {cache:?}");
        }
        // These directories survive a reboot, or are someone's explicit choice.
        for runtime in [None, Some(""), Some("/run/user/1000")] {
            assert_eq!(of("/home/me/.cache/rch/rch.sock", runtime), None);
            assert_eq!(of("/tmp/isolated/rch.sock", runtime), None);
        }
        assert_eq!(of("/runner/rch.sock", None), None);
        // Two sockets never share ownership.
        assert_ne!(of("/run/a-b/rch.sock", None), of("/run/a/b/rch.sock", None));
        assert_ne!(
            of("/run/a\\x2db/rch.sock", None),
            of("/run/a-b/rch.sock", None)
        );
    }

    #[tokio::test]
    async fn state_returns_after_the_runtime_directory_was_emptied() {
        let host = Host::new();
        host.write_all("before the reboot");
        assert!(host.start().finish(LIMIT).await);
        host.empty_runtime_directory();

        restore_missing(&host.history, &host.mirror);
        for (extension, _) in FILES {
            assert_eq!(
                fs::read_to_string(host.live(extension)).unwrap(),
                format!("{extension} before the reboot")
            );
            // Commands and project names are nobody else's business.
            let mode = fs::metadata(host.copy(extension))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{extension}");
        }
        let mode = fs::metadata(&host.mirror).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
    }

    #[tokio::test]
    async fn a_file_beside_the_socket_wins_over_its_copy() {
        let host = Host::new();
        host.write_all("old");
        assert!(host.start().finish(LIMIT).await);
        // Written by a daemon that kept no copies, after a downgrade.
        host.write_all("newer");
        fs::remove_file(host.live("footprints.json")).unwrap();

        restore_missing(&host.history, &host.mirror);
        for extension in ["ownership.json", "jsonl", "live_checkouts.json"] {
            assert_eq!(
                fs::read_to_string(host.live(extension)).unwrap(),
                format!("{extension} newer")
            );
        }
        assert_eq!(
            fs::read_to_string(host.live("footprints.json")).unwrap(),
            "footprints.json old"
        );
    }

    #[test]
    fn a_first_start_has_nothing_to_restore() {
        let host = Host::new();
        restore_missing(&host.history, &host.mirror);
        for (extension, _) in FILES {
            assert!(!host.live(extension).exists(), "{extension}");
        }
    }

    /// A power loss gives no chance for a last copy.
    #[tokio::test]
    async fn changes_are_copied_while_the_daemon_runs() {
        let host = Host::new();
        let mirror = host.start();
        fs::write(host.live("ownership.json"), "one build").unwrap();
        host.wait_for_copy("ownership.json", "one build");

        // Snapshots of the same size are replaced by rename.
        let staged = host.live("ownership.tmp");
        fs::write(&staged, "two build").unwrap();
        fs::rename(&staged, host.live("ownership.json")).unwrap();
        host.wait_for_copy("ownership.json", "two build");

        // The history log grows in place.
        fs::write(host.live("jsonl"), "first\n").unwrap();
        host.wait_for_copy("jsonl", "first\n");
        let mut log = OpenOptions::new()
            .append(true)
            .open(host.live("jsonl"))
            .unwrap();
        log.write_all(b"second\n").unwrap();
        host.wait_for_copy("jsonl", "first\nsecond\n");
        assert!(mirror.finish(LIMIT).await);
    }

    #[tokio::test]
    async fn an_unwritable_state_directory_only_costs_the_copies() {
        let host = Host::new();
        host.write_all("live");
        let state = host.root.path().join("state");
        fs::write(&state, "not a directory").unwrap();
        let mirror = host.start();
        std::thread::sleep(TICK * 5);
        assert!(!host.mirror.exists());

        // Once there is room again, the copies follow without a change.
        fs::rename(&state, host.root.path().join("aside")).unwrap();
        host.wait_for_copy("ownership.json", "ownership.json live");
        assert!(mirror.finish(LIMIT).await);
        assert_eq!(
            fs::read_to_string(host.live("ownership.json")).unwrap(),
            "ownership.json live"
        );
    }

    #[tokio::test]
    async fn an_interrupted_copy_leaves_the_last_complete_one() {
        let host = Host::new();
        host.write_all("complete");
        assert!(host.start().finish(LIMIT).await);
        // The daemon died after it wrote a part of the next copy.
        let mut staged = host.copy("ownership.json").into_os_string();
        staged.push(".copy");
        fs::write(&staged, "owner").unwrap();
        host.empty_runtime_directory();

        restore_missing(&host.history, &host.mirror);
        assert_eq!(
            fs::read_to_string(host.live("ownership.json")).unwrap(),
            "ownership.json complete"
        );
        fs::write(host.live("ownership.json"), "next").unwrap();
        assert!(host.start().finish(LIMIT).await);
        assert_eq!(
            fs::read_to_string(host.copy("ownership.json")).unwrap(),
            "next"
        );
        assert!(!Path::new(&staged).exists());
    }

    /// The stop has its own deadline, which a hanging disk must not use up.
    #[tokio::test]
    async fn a_stop_does_not_wait_for_a_copy_that_hangs() {
        let host = Host::new();
        // Reading a pipe that nobody writes to blocks, like a stalled disk.
        let made = std::process::Command::new("mkfifo")
            .arg(host.live("ownership.json"))
            .status()
            .unwrap();
        assert!(made.success());
        let mirror = host.start();
        let started = Instant::now();
        assert!(!mirror.finish(Duration::from_millis(200)).await);
        assert!(started.elapsed() < LIMIT);
    }
}
