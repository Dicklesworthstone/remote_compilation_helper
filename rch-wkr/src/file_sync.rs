//! Exact-file durability barriers for remote completion and source records.
//!
//! A barrier flushes only the named files/directories. It must never fall back
//! to a filesystem-wide sync, and a failed flush must leave ownership held.

const PROBE_REPLY: &str = "rch-wkr file-sync v1";
const CONFIRMED_REPLY: &str = "rch-wkr file-sync confirmed v1";
/// Linux reports a failed writeback once. A caller that answered it with
/// another flush could see success for entries that are lost, so it is told.
const FLUSH_FAILED_REPLY: &str = "rch-wkr file-sync flush failed v1";
const REFUSAL_EXIT: i32 = 74;

pub fn main(arguments: &[String]) -> i32 {
    match run(arguments) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("RCH_FILE_SYNC_UNCONFIRMED {error}");
            REFUSAL_EXIT
        }
    }
}

fn run(arguments: &[String]) -> std::io::Result<()> {
    match arguments.split_first() {
        Some((operation, [])) if operation == "probe" => {
            require_supported()?;
            println!("{PROBE_REPLY}");
            Ok(())
        }
        Some((operation, paths)) if operation == "sync" => {
            require_supported()?;
            for path in paths {
                sync_path(std::path::Path::new(path)).map_err(|error| {
                    std::io::Error::new(error.kind(), format!("{path:?}: {error}"))
                })?;
            }
            Ok(())
        }
        Some((operation, [record_directory, paths @ ..]))
            if operation == "confirm" && !paths.is_empty() =>
        {
            require_supported()?;
            confirm_directories(record_directory, paths)?;
            println!("{CONFIRMED_REPLY}");
            Ok(())
        }
        _ => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected probe, sync <path>... or confirm <record-directory> <path>...",
        )),
    }
}

#[cfg(unix)]
fn require_supported() -> std::io::Result<()> {
    Ok(())
}

#[cfg(not(unix))]
fn require_supported() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "descriptor-based file and directory sync requires a Unix worker",
    ))
}

#[cfg(unix)]
fn sync_path(path: &std::path::Path) -> std::io::Result<()> {
    Ok(rustix::fs::fsync(open_for_barrier(path)?)?)
}

#[cfg(unix)]
fn open_for_barrier(path: &std::path::Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::fs::{FileType, Mode, OFlags, fstat, open};

    // NONBLOCK keeps a substituted FIFO from wedging recovery; NOCTTY avoids
    // acquiring a terminal if a record was replaced with a device. The final
    // component must never be a symlink. Parent aliases (e.g. Darwin /tmp) are
    // permitted, as they are for the writers of these owned records.
    let descriptor = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::empty(),
    )?;
    let metadata = fstat(&descriptor)?;
    if !matches!(
        FileType::from_raw_mode(metadata.st_mode),
        FileType::RegularFile | FileType::Directory
    ) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "durability barrier requires a regular file or directory",
        ));
    }
    Ok(descriptor)
}

#[cfg(not(unix))]
fn sync_path(_path: &std::path::Path) -> std::io::Result<()> {
    require_supported()
}

#[cfg(not(unix))]
fn confirm_directories(_record_directory: &str, _paths: &[String]) -> std::io::Result<()> {
    require_supported()
}

#[cfg(unix)]
fn confirm_directories(record_directory: &str, paths: &[String]) -> std::io::Result<()> {
    confirm_directories_with(record_directory.as_ref(), paths, |directory| {
        Ok(rustix::fs::fsync(directory).inspect_err(|_| println!("{FLUSH_FAILED_REPLY}"))?)
    })
}

/// Make these directories and the entries that name them durable. A path that
/// ends in `/.` may name an alias of its directory.
///
/// Every build asks for the same directories, and on a stalling disk these
/// flushes alone outlasted the preparation of its source (bd-uhk9u). So a
/// record in `record_directory` keeps what was flushed, and nothing is flushed
/// again while each directory, its parent and its alias are still the same.
/// Only a directory moved away and back goes unnoticed; RCH moves none of
/// these. The record is not flushed: a crash that loses it costs one more
/// round.
#[cfg(unix)]
fn confirm_directories_with(
    record_directory: &std::path::Path,
    paths: &[String],
    mut flush: impl FnMut(&std::os::fd::OwnedFd) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let identities = directory_identities(paths)?;
    let key = blake3::hash(paths.join("\n").as_bytes()).to_hex();
    let record = record_directory.join(format!("durable-directories-{}", &key[..16]));
    if identities.is_some() && read_record(&record) == identities {
        return Ok(());
    }

    let mut flushed = std::collections::HashSet::new();
    for path in paths {
        let parent = named_entry(path).parent().map(|parent| parent.join("."));
        for directory in [Some(path.into()), parent].into_iter().flatten() {
            let descriptor = open_for_barrier(&directory).map_err(|error| {
                std::io::Error::new(error.kind(), format!("{directory:?}: {error}"))
            })?;
            let info = rustix::fs::fstat(&descriptor)?;
            if flushed.insert((info.st_dev, info.st_ino)) {
                flush(&descriptor)?;
            }
        }
    }

    if let Some(identities) = identities {
        if directory_identities(paths)?.as_ref() != Some(&identities) {
            return Err(std::io::Error::other(
                "a directory was replaced during the flush",
            ));
        }
        let _ = write_record(&record, &identities);
    }
    Ok(())
}

/// The entry itself, which is an alias if the path has to end in `/.`.
#[cfg(unix)]
fn named_entry(path: &str) -> &std::path::Path {
    std::path::Path::new(match path.strip_suffix("/.") {
        Some("") => "/",
        Some(entry) => entry,
        None => path,
    })
}

/// What tells each directory, its parent and its alias from a replacement.
/// `None` if the filesystem does not say when a directory was created, because
/// a new directory can get the inode number of a deleted one.
#[cfg(unix)]
fn directory_identities(paths: &[String]) -> std::io::Result<Option<String>> {
    use std::fmt::Write as _;
    use std::os::unix::fs::MetadataExt as _;

    let mut identities = String::from("rch-wkr durable directories v1\n");
    for path in paths {
        let entry = named_entry(path);
        let _ = write!(identities, "{entry:?}");
        // A rename or a new target changes the status of an alias. That of a
        // directory also changes with every entry, so it says nothing here.
        let alias = std::fs::symlink_metadata(entry)?;
        if alias.is_symlink() {
            let _ = write!(
                identities,
                " alias {}:{} {}.{}",
                alias.dev(),
                alias.ino(),
                alias.ctime(),
                alias.ctime_nsec()
            );
        }
        let parent = entry.parent().map(std::fs::metadata).transpose()?;
        for directory in [Some(std::fs::metadata(entry)?), parent]
            .into_iter()
            .flatten()
        {
            let Some(created) = directory
                .created()
                .ok()
                .and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok())
            else {
                return Ok(None);
            };
            let _ = write!(
                identities,
                " {}:{} {}",
                directory.dev(),
                directory.ino(),
                created.as_nanos()
            );
        }
        identities.push('\n');
    }
    Ok(Some(identities))
}

/// Open a record only if it is a file that nobody else can write.
#[cfg(unix)]
fn open_record(
    record: &std::path::Path,
    access: rustix::fs::OFlags,
) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::fs::MetadataExt as _;

    let file = std::fs::File::from(rustix::fs::open(
        record,
        access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY,
        Mode::RUSR | Mode::WUSR,
    )?);
    let info = file.metadata()?;
    if !info.is_file()
        || info.uid() != rustix::process::geteuid().as_raw()
        || info.mode() & 0o022 != 0
        || info.nlink() != 1
    {
        return Err(std::io::Error::other("not a private record"));
    }
    Ok(file)
}

#[cfg(unix)]
fn read_record(record: &std::path::Path) -> Option<String> {
    use std::io::Read as _;

    let mut text = String::new();
    open_record(record, rustix::fs::OFlags::RDONLY)
        .ok()?
        .take(64 * 1024)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

/// A reader that meets a half-written record finds it different and flushes.
#[cfg(unix)]
fn write_record(record: &std::path::Path, identities: &str) -> std::io::Result<()> {
    use rustix::fs::OFlags;
    use std::io::Write as _;

    let mut file = open_record(record, OFlags::WRONLY | OFlags::CREATE)?;
    file.set_len(0)?;
    file.write_all(identities.as_bytes())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn flushes_named_file_and_directory_without_changing_bytes() {
        let directory = tempfile::tempdir().unwrap();
        let record = directory.path().join("completion.pending");
        std::fs::write(&record, b"owned-build 7\n").unwrap();
        sync_path(&record).unwrap();
        sync_path(directory.path()).unwrap();
        assert_eq!(std::fs::read(&record).unwrap(), b"owned-build 7\n");
    }

    #[test]
    fn refuses_missing_files_and_final_symlinks() {
        let directory = tempfile::tempdir().unwrap();
        let record = directory.path().join("completion");
        assert_eq!(
            sync_path(&record).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        symlink(directory.path(), &record).unwrap();
        assert!(sync_path(&record).is_err());
    }

    #[test]
    fn accepts_parent_aliases_but_not_special_entries() {
        let directory = tempfile::tempdir().unwrap();
        let owned = directory.path().join("owned");
        std::fs::create_dir(&owned).unwrap();
        let alias = directory.path().join("alias");
        symlink(&owned, &alias).unwrap();
        std::fs::write(owned.join("record"), b"receipt").unwrap();
        sync_path(&alias.join("record")).unwrap();

        let fifo = owned.join("fifo");
        #[cfg(not(target_vendor = "apple"))]
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        #[cfg(target_vendor = "apple")]
        assert!(
            std::process::Command::new("/usr/bin/mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert_eq!(
            sync_path(&fifo).unwrap_err().kind(),
            std::io::ErrorKind::InvalidInput
        );
    }

    /// A registry and a source root behind an alias, as every build names them.
    struct Confirmed {
        root: tempfile::TempDir,
        paths: Vec<String>,
    }

    impl Confirmed {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            for directory in ["registry/released", "mount/projects", "other"] {
                std::fs::create_dir_all(root.path().join(directory)).unwrap();
            }
            symlink(root.path().join("mount/projects"), root.path().join("dp")).unwrap();
            let paths = ["registry/released", "registry", "mount/projects/.", "dp/."]
                .map(|path| format!("{}/{path}", root.path().display()))
                .to_vec();
            assert!(
                directory_identities(&paths).unwrap().is_some(),
                "this test needs a filesystem with creation times"
            );
            Self { root, paths }
        }

        fn at(&self, path: &str) -> std::path::PathBuf {
            self.root.path().join(path)
        }

        /// The number of flushes, of which `failing` (from 1) fails.
        fn flushes(&self, failing: usize) -> (usize, bool) {
            let mut flushes = 0;
            let result = confirm_directories_with(&self.at("registry"), &self.paths, |_| {
                flushes += 1;
                if flushes == failing {
                    return Err(std::io::Error::other("injected"));
                }
                Ok(())
            });
            assert_eq!(result.is_err(), failing != 0, "{result:?}");
            (flushes, result.is_ok())
        }

        fn record(&self) -> std::path::PathBuf {
            let records: Vec<_> = std::fs::read_dir(self.at("registry"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .filter(|path| path.is_symlink() || path.is_file())
                .collect();
            assert_eq!(records.len(), 1, "{records:?}");
            records[0].clone()
        }
    }

    // released, registry, the root, projects and mount.
    const ALL: (usize, bool) = (5, true);
    const NONE: (usize, bool) = (0, true);

    #[test]
    fn confirmed_directories_are_flushed_once_until_one_is_replaced() {
        let fixture = Confirmed::new();
        assert_eq!(fixture.flushes(0), ALL);
        assert_eq!(fixture.flushes(0), NONE);

        // New entries do not make the directories themselves new.
        std::fs::write(fixture.at("registry/a.claim"), b"claim").unwrap();
        std::fs::create_dir(fixture.at("mount/projects/repo")).unwrap();
        assert_eq!(fixture.flushes(0), NONE);
        std::fs::rename(
            fixture.at("registry/a.claim"),
            fixture.at("registry/released/a.claim"),
        )
        .unwrap();
        assert_eq!(fixture.flushes(0), NONE);

        // The same name, but another directory.
        std::fs::rename(fixture.at("registry/released"), fixture.at("other/old")).unwrap();
        std::fs::create_dir(fixture.at("registry/released")).unwrap();
        assert_eq!(fixture.flushes(0), ALL);
        assert_eq!(fixture.flushes(0), NONE);

        // The same target, but another alias.
        std::fs::rename(fixture.at("dp"), fixture.at("other/dp")).unwrap();
        symlink(fixture.at("mount/projects"), fixture.at("dp")).unwrap();
        assert_eq!(fixture.flushes(0), ALL);
        assert_eq!(fixture.flushes(0), NONE);

        // The same alias, but its entry was written again. File times can be
        // a few milliseconds coarse.
        std::thread::sleep(std::time::Duration::from_millis(30));
        std::fs::rename(fixture.at("dp"), fixture.at("other/moved")).unwrap();
        std::fs::rename(fixture.at("other/moved"), fixture.at("dp")).unwrap();
        assert_eq!(fixture.flushes(0), ALL);
        assert_eq!(fixture.flushes(0), NONE);

        // The same directory, but in another parent of the same name.
        std::fs::rename(fixture.at("mount"), fixture.at("other/mount")).unwrap();
        std::fs::create_dir(fixture.at("mount")).unwrap();
        std::fs::rename(
            fixture.at("other/mount/projects"),
            fixture.at("mount/projects"),
        )
        .unwrap();
        assert_eq!(fixture.flushes(0), ALL);
        assert_eq!(fixture.flushes(0), NONE);

        // The same alias, but another directory behind it.
        std::fs::rename(fixture.at("mount/projects"), fixture.at("other/projects")).unwrap();
        std::fs::create_dir(fixture.at("mount/projects")).unwrap();
        assert_eq!(fixture.flushes(0), ALL);
        assert_eq!(fixture.flushes(0), NONE);

        std::fs::rename(fixture.at("registry/released"), fixture.at("other/last")).unwrap();
        assert!(
            confirm_directories_with(&fixture.at("registry"), &fixture.paths, |_| Ok(())).is_err()
        );
    }

    /// A new directory can get the inode number of a deleted one.
    #[test]
    fn only_a_known_creation_time_identifies_a_directory() {
        use std::os::unix::fs::MetadataExt as _;

        let fixture = Confirmed::new();
        let registry = std::fs::metadata(fixture.at("registry")).unwrap();
        let created = registry
            .created()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let expected = format!(" {}:{} {created}", registry.dev(), registry.ino());
        let identities = directory_identities(&fixture.paths).unwrap().unwrap();
        // As the parent of `released`, and as itself.
        assert_eq!(identities.matches(&expected).count(), 2, "{identities}");

        #[cfg(target_os = "linux")]
        assert_eq!(directory_identities(&["/proc/.".into()]).unwrap(), None);
    }

    #[test]
    fn a_failed_or_overtaken_flush_confirms_nothing() {
        let fixture = Confirmed::new();
        for failing in 1..=5 {
            assert_eq!(fixture.flushes(failing), (failing, false));
        }

        // Replaced after its own flush, while a later one still runs.
        let mut flushes = 0;
        confirm_directories_with(&fixture.at("registry"), &fixture.paths, |_| {
            flushes += 1;
            if flushes == 4 {
                std::fs::rename(fixture.at("registry/released"), fixture.at("other/old"))?;
                std::fs::create_dir(fixture.at("registry/released"))?;
            }
            Ok(())
        })
        .unwrap_err();
        assert_eq!(flushes, 5);
        assert_eq!(fixture.flushes(0), ALL);
        assert_eq!(fixture.flushes(0), NONE);
    }

    #[test]
    fn an_untrusted_record_is_never_believed_or_written_through() {
        use std::os::unix::fs::PermissionsExt as _;

        let fixture = Confirmed::new();
        assert_eq!(fixture.flushes(0), ALL);
        let record = fixture.record();
        let genuine = std::fs::read(&record).unwrap();

        for damaged in [
            &genuine[..genuine.len() - 1],
            b"",
            b"\xff\xfe",
            b"rch-wkr\n",
        ] {
            std::fs::write(&record, damaged).unwrap();
            assert_eq!(fixture.flushes(0), ALL, "{damaged:?}");
            assert_eq!(std::fs::read(&record).unwrap(), genuine);
        }

        // One that others may write stays as it is, whatever it says.
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert_eq!(fixture.flushes(0), ALL);
        assert_eq!(fixture.flushes(0), ALL);

        // Nor does one with a second name count.
        std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(fixture.flushes(0), NONE);
        std::fs::hard_link(&record, fixture.at("other/second")).unwrap();
        assert_eq!(fixture.flushes(0), ALL);
        assert_eq!(fixture.flushes(0), ALL);
        std::fs::remove_file(fixture.at("other/second")).unwrap();
        assert_eq!(fixture.flushes(0), NONE);

        let elsewhere = fixture.at("other/record");
        std::fs::rename(&record, &elsewhere).unwrap();
        symlink(&elsewhere, &record).unwrap();
        assert_eq!(fixture.flushes(0), ALL);
        assert_eq!(fixture.flushes(0), ALL);
        assert_eq!(std::fs::read(&elsewhere).unwrap(), genuine);

        // Nor does a record that cannot be kept stop a build.
        std::fs::rename(&record, fixture.at("other/link")).unwrap();
        std::fs::create_dir(&record).unwrap();
        assert_eq!(fixture.flushes(0), ALL);
    }

    #[test]
    fn confirm_follows_only_a_path_that_may_be_an_alias() {
        let fixture = Confirmed::new();
        let registry = fixture.at("registry").display().to_string();
        let alias = fixture.at("dp").display().to_string();
        let confirm = |path: &str| run(&["confirm".into(), registry.clone(), path.into()]);
        assert!(confirm(&format!("{alias}/.")).is_ok());
        assert!(confirm(&alias).is_err());
        assert!(confirm("/.").is_ok());
        // Nothing can be flushed there.
        #[cfg(target_os = "linux")]
        assert!(confirm("/proc/.").is_err());
        assert!(run(&["confirm".into(), registry.clone()]).is_err());
        assert!(run(&["confirm".into()]).is_err());
    }

    #[test]
    fn does_not_skip_a_failed_barrier() {
        let directory = tempfile::tempdir().unwrap();
        let existing = directory.path().join("record");
        std::fs::write(&existing, b"receipt").unwrap();
        assert!(
            run(&[
                "sync".into(),
                directory.path().join("absent").display().to_string(),
                existing.display().to_string(),
            ])
            .is_err()
        );
        assert!(run(&["sync".into()]).is_ok());
        assert!(run(&[]).is_err());
        assert!(run(&["probe".into(), "unexpected".into()]).is_err());
        assert!(run(&["other".into()]).is_err());
    }
}
