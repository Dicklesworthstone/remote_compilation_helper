//! Durable, non-replacing retirement of an owned source tree into its sibling.
//!
//! The dispatcher owns the source activity grant. This helper seals the exact
//! identity and both literal paths before an atomic Linux no-replace rename;
//! retries accept only that sealed directory. It never copies or removes data.
//!
//! Sealed copies of one project repeat most of their files. `share-plan` pairs
//! each new copy with the one before it, and `share` gives files with the same
//! content one inode (bd-ojagc). Every path keeps its content, mode and owner.

use anyhow::Result;
use std::io::Write;

const REFUSED_EXIT: i32 = 74;

/// Run before the async runtime and optional logging sinks are initialized.
pub fn main(arguments: &[String]) -> i32 {
    let result = run(arguments).and_then(|reply| {
        writeln!(std::io::stdout().lock(), "{reply}")?;
        Ok(())
    });
    match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("RCH_SOURCE_RETENTION_REFUSED: {error:#}");
            REFUSED_EXIT
        }
    }
}

#[cfg(target_os = "linux")]
fn run(arguments: &[String]) -> Result<String> {
    linux::run(arguments)
}

#[cfg(not(target_os = "linux"))]
fn run(_arguments: &[String]) -> Result<String> {
    anyhow::bail!("Linux source retention required")
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use anyhow::{Context, ensure};
    use rustix::fd::{AsFd, OwnedFd};
    use rustix::fs::{Advice, AtFlags, Dir, FileType, Mode, OFlags, RenameFlags, Stat, XattrFlags};
    use rustix::io::Errno;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;
    use std::ffi::{CStr, CString};
    use std::os::unix::fs::MetadataExt as _;
    use std::time::{Duration, Instant};

    const PROBE_REPLY: &str = "rch-wkr source-retain v1";
    const RETAINED_REPLY: &str = "RCH_SOURCE_RETAINED";
    const ABSENT_REPLY: &str = "RCH_SOURCE_ABSENT_BEFORE_MATERIALIZATION";
    const MARKER_NAME: &str = ".rch-retention-v1";
    const DIRECTORY_FLAGS: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    /// How far a copy has been compared with the one before it: the number of its
    /// entries that are done, or `all`.
    const SHARED_ATTRIBUTE: &str = "user.rch.shared-v1";
    /// The second name of a shared file, for the moment before it replaces the
    /// file of the copy.
    const SHARE_LINK: &CStr = c".rch-share-v1";
    /// Below ext4's limit of 65,000 names for one file.
    const SHARE_MAX_LINKS: u32 = 60_000;
    /// Each level holds two descriptors open.
    const SHARE_MAX_DEPTH: usize = 128;

    pub(super) fn run(arguments: &[String]) -> Result<String> {
        capability()?;
        match arguments {
            [operation] if operation == "probe" => Ok(PROBE_REPLY.to_owned()),
            [operation, root, retained, identity, allow_absent] if operation == "retain" => {
                let request = Request::new(root, retained, identity, allow_absent)?;
                retain(&request, |_| Ok(())).map(str::to_owned)
            }
            [operation, base, newer_than_secs] if operation == "share-plan" => {
                share_plan(base, newer_than_secs.parse().context("invalid age limit")?)
            }
            [operation, copy, earlier, limit_secs] if operation == "share" => {
                let limit = Duration::from_secs(limit_secs.parse().context("invalid time limit")?);
                share(copy, earlier, limit).map(|sharing| sharing.report())
            }
            _ => anyhow::bail!("invalid retention arguments"),
        }
    }

    fn capability() -> Result<()> {
        // Empty names cannot select or mutate any entry. ENOENT proves the
        // actual no-replace syscall is available; ENOSYS/EPERM never do.
        ensure!(
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                "",
                rustix::fs::CWD,
                "",
                RenameFlags::NOREPLACE,
            ) == Err(Errno::NOENT),
            "Linux no-replace rename syscall unavailable"
        );
        Ok(())
    }

    struct Request<'a> {
        root: &'a str,
        retained: &'a str,
        identity: &'a str,
        parent: &'a str,
        source_name: &'a str,
        retained_name: &'a str,
        allow_absent: bool,
    }

    fn literal(path: &str) -> bool {
        path.starts_with('/')
            && !path.ends_with('/')
            && !path.contains('\\')
            && !path.chars().any(char::is_control)
            && path[1..]
                .split('/')
                .all(|part| !matches!(part, "" | "." | ".."))
    }

    impl<'a> Request<'a> {
        fn new(
            root: &'a str,
            retained: &'a str,
            identity: &'a str,
            allow_absent: &str,
        ) -> Result<Self> {
            ensure!(
                literal(root) && literal(retained) && root != retained,
                "invalid retained siblings"
            );
            let (parent, source_name) = root.rsplit_once('/').context("invalid source path")?;
            let (retained_parent, retained_name) =
                retained.rsplit_once('/').context("invalid retained path")?;
            ensure!(parent == retained_parent, "invalid retained siblings");
            ensure!(
                identity.len() == 32
                    && identity
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
                "invalid source identity"
            );
            ensure!(matches!(allow_absent, "0" | "1"), "invalid absence policy");
            Ok(Self {
                root,
                retained,
                identity,
                parent,
                source_name,
                retained_name,
                allow_absent: allow_absent == "1",
            })
        }
    }

    fn same_inode(left: &Stat, right: &Stat) -> bool {
        left.st_dev == right.st_dev && left.st_ino == right.st_ino
    }

    fn metadata(directory: impl AsFd, name: impl rustix::path::Arg) -> Result<Option<Stat>> {
        match rustix::fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(info) => Ok(Some(info)),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    struct Parent<'a> {
        directories: Vec<OwnedFd>,
        names: Vec<&'a str>,
    }

    impl<'a> Parent<'a> {
        fn open(path: &'a str, allow_absent: bool) -> Result<Option<Self>> {
            let mut parent = Self {
                directories: vec![rustix::fs::open("/", DIRECTORY_FLAGS, Mode::empty())?],
                names: Vec::new(),
            };
            for component in path.split('/').filter(|component| !component.is_empty()) {
                let next = match rustix::fs::openat(
                    parent.descriptor(),
                    component,
                    DIRECTORY_FLAGS,
                    Mode::empty(),
                ) {
                    Ok(next) => next,
                    Err(Errno::NOENT) if allow_absent => {
                        parent.verify()?;
                        ensure!(
                            metadata(parent.descriptor(), component)?.is_none(),
                            "source parent appeared during absence observation"
                        );
                        return Ok(None);
                    }
                    Err(error) => {
                        return Err(error).context("open materialized source parent");
                    }
                };
                parent.directories.push(next);
                parent.names.push(component);
            }
            parent.verify()?;
            Ok(Some(parent))
        }

        fn descriptor(&self) -> &OwnedFd {
            self.directories.last().expect("root descriptor retained")
        }

        fn verify(&self) -> Result<()> {
            // Retain every ancestor until the final acknowledgement. A rename
            // in a detached/replaced parent is not retention at the bound path.
            for (edge, name) in self.directories.windows(2).zip(&self.names).rev() {
                ensure!(
                    same_inode(
                        &rustix::fs::statat(&edge[0], *name, AtFlags::SYMLINK_NOFOLLOW)?,
                        &rustix::fs::fstat(&edge[1])?,
                    ),
                    "source parent changed during retention"
                );
            }
            Ok(())
        }
    }

    fn owned_directory(parent: &OwnedFd, name: &str) -> Result<OwnedFd> {
        let directory = rustix::fs::openat(parent, name, DIRECTORY_FLAGS, Mode::empty())
            .context("open owned source directory")?;
        ensure!(
            rustix::fs::fstat(&directory)?.st_uid == rustix::process::geteuid().as_raw(),
            "source directory has a foreign owner"
        );
        Ok(directory)
    }

    fn marker_value(request: &Request<'_>) -> String {
        use std::fmt::Write as _;

        // Preserve the existing marker's exact ASCII JSON preimage. In
        // particular non-ASCII paths use lowercase UTF-16 escape sequences,
        // including surrogate pairs, rather than serde_json's UTF-8 spelling.
        let mut preimage = String::from("[");
        for (index, value) in [
            "rch.source_retention.v1",
            request.identity,
            request.root,
            request.retained,
        ]
        .into_iter()
        .enumerate()
        {
            if index != 0 {
                preimage.push(',');
            }
            preimage.push('"');
            for character in value.chars() {
                match character {
                    '"' => preimage.push_str("\\\""),
                    '\\' => preimage.push_str("\\\\"),
                    ' '..='~' => preimage.push(character),
                    other => {
                        let mut units = [0u16; 2];
                        for unit in other.encode_utf16(&mut units) {
                            let _ = write!(preimage, "\\u{unit:04x}");
                        }
                    }
                }
            }
            preimage.push('"');
        }
        preimage.push(']');
        let hash = Sha256::digest(preimage.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        format!("rch-retention-v1:{}:{hash}", request.identity)
    }

    fn marker(directory: &OwnedFd, value: &str, create: bool) -> Result<()> {
        if create {
            match rustix::fs::symlinkat(value, directory, MARKER_NAME) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(error) => return Err(error).context("seal source retention identity"),
            }
        }
        let entry = rustix::fs::statat(directory, MARKER_NAME, AtFlags::SYMLINK_NOFOLLOW)?;
        ensure!(
            FileType::from_raw_mode(entry.st_mode) == FileType::Symlink
                && entry.st_uid == rustix::process::geteuid().as_raw()
                && rustix::fs::readlinkat(directory, MARKER_NAME, Vec::new())?.as_bytes()
                    == value.as_bytes(),
            "source retention marker does not bind this identity and both paths"
        );
        ensure!(
            same_inode(
                &entry,
                &rustix::fs::statat(directory, MARKER_NAME, AtFlags::SYMLINK_NOFOLLOW)?,
            ),
            "source retention marker changed during observation"
        );
        rustix::fs::fsync(directory).context("sync source retention marker")?;
        Ok(())
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Observation {
        ParentOpened,
        MarkerSealed,
        BeforeRename,
        Renamed,
        Reconcile,
    }

    fn retain(
        request: &Request<'_>,
        mut observe: impl FnMut(Observation) -> Result<()>,
    ) -> Result<&'static str> {
        let Some(parent) = Parent::open(request.parent, request.allow_absent)? else {
            return Ok(ABSENT_REPLY);
        };
        observe(Observation::ParentOpened)?;
        let directory = parent.descriptor();
        let source = metadata(directory, request.source_name)?;
        let destination = metadata(directory, request.retained_name)?;
        let value = marker_value(request);
        let Some(source) = source else {
            if destination.is_none() {
                ensure!(
                    request.allow_absent,
                    "materialized source and retained snapshot are both missing"
                );
                parent.verify()?;
                ensure!(
                    metadata(directory, request.source_name)?.is_none()
                        && metadata(directory, request.retained_name)?.is_none(),
                    "source appeared during absence observation"
                );
                return Ok(ABSENT_REPLY);
            }
            let retained = owned_directory(directory, request.retained_name)?;
            marker(&retained, &value, false)?;
            rustix::fs::fsync(directory).context("sync retained source parent")?;
            observe(Observation::Reconcile)?;
            ensure!(
                metadata(directory, request.source_name)?.is_none(),
                "source appeared during retention reconciliation"
            );
            let current = metadata(directory, request.retained_name)?;
            let held = rustix::fs::fstat(&retained)?;
            ensure!(
                current
                    .as_ref()
                    .is_some_and(|current| same_inode(current, &held)),
                "retained source changed during reconciliation"
            );
            parent.verify()?;
            return Ok(RETAINED_REPLY);
        };
        ensure!(
            FileType::from_raw_mode(source.st_mode) == FileType::Directory,
            "source root is not a real directory"
        );
        ensure!(
            destination.is_none(),
            "retained destination already exists while source is present"
        );
        let source_directory = owned_directory(directory, request.source_name)?;
        let held = rustix::fs::fstat(&source_directory)?;
        ensure!(
            same_inode(&source, &held),
            "source changed before retention"
        );
        marker(&source_directory, &value, true)?;
        observe(Observation::MarkerSealed)?;
        let current = metadata(directory, request.source_name)?;
        ensure!(
            current
                .as_ref()
                .is_some_and(|current| same_inode(current, &held)),
            "source changed before no-replace rename"
        );
        parent.verify()?;
        observe(Observation::BeforeRename)?;
        rustix::fs::renameat_with(
            directory,
            request.source_name,
            directory,
            request.retained_name,
            RenameFlags::NOREPLACE,
        )
        .context("source no-replace rename refused")?;
        rustix::fs::fsync(directory).context("sync source retirement rename")?;
        observe(Observation::Renamed)?;
        let current = metadata(directory, request.retained_name)?;
        ensure!(
            metadata(directory, request.source_name)?.is_none()
                && current
                    .as_ref()
                    .is_some_and(|current| same_inode(current, &held)),
            "source retention did not preserve the exact directory"
        );
        marker(&source_directory, &value, false)?;
        parent.verify()?;
        Ok(RETAINED_REPLY)
    }

    /// The identity in the name of a sealed copy, and the name before it.
    /// The same names as `retained_source_retirement_command` accepts.
    fn retained_name(name: &str) -> Option<(&str, &str)> {
        let (source, identity) = name.rsplit_once(".retained-")?;
        let key = source
            .strip_prefix("source-content-pair-")
            .unwrap_or(source);
        let key = key.strip_prefix("paired-").unwrap_or(key);
        let hex = |text: &str| {
            text.bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        };
        (identity.len() == 32 && matches!(key.len(), 16 | 32) && hex(identity) && hex(key))
            .then_some((source, identity))
    }

    /// The number of the first entry of a copy that has not been compared yet.
    /// `None` after the last one, and where this cannot be recorded.
    fn next_entry(copy: impl AsFd) -> Option<u64> {
        let mut value = [0u8; 24];
        match rustix::fs::fgetxattr(copy, SHARED_ATTRIBUTE, &mut value) {
            Ok(length) => std::str::from_utf8(value.get(..length)?).ok()?.parse().ok(),
            Err(Errno::NODATA) => Some(0),
            Err(_) => None,
        }
    }

    /// One line `RCH_SOURCE_PAIR <copy> <earlier copy>` for every copy that was
    /// sealed less than `newer_than_secs` ago and has not been compared to its
    /// end. Copies belong together if they lie in the same project folder, or if
    /// they lie in `base` itself and have the same key. Nothing is changed.
    ///
    /// The oldest go first, because a copy takes files over only while no other
    /// copy shares its own. Projects with a copy that an earlier pass could not
    /// finish go last, so that it does not hold up all others again.
    ///
    /// [`share`] renews the times of a copy's top folder, and the age limit for
    /// removal is read from them. The seal keeps its time, so `newer_than_secs`
    /// bounds that delay.
    fn share_plan(base: &str, newer_than_secs: u64) -> Result<String> {
        struct Copy {
            sealed: (i64, i64),
            path: String,
            next: Option<u64>,
        }

        ensure!(literal(base), "invalid staging base");
        let own = rustix::process::geteuid().as_raw();
        let mut groups: BTreeMap<String, Vec<Copy>> = BTreeMap::new();
        // Folders come and go while builds run: what cannot be read is left out.
        let mut collect = |folder: &str, by_name: bool| {
            let mut projects = Vec::new();
            for entry in std::fs::read_dir(folder).into_iter().flatten().flatten() {
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                let path = format!("{folder}/{name}");
                let plain = |byte: u8| byte.is_ascii_alphanumeric() || b"._/+@=,:-".contains(&byte);
                let Ok(info) = std::fs::symlink_metadata(&path) else {
                    continue;
                };
                if !info.is_dir() || name.starts_with('.') || !path.bytes().all(plain) {
                    continue;
                }
                let Some((source, _)) = retained_name(&name) else {
                    projects.push(path);
                    continue;
                };
                if info.uid() != own || (by_name && !source.starts_with("source-content-pair-")) {
                    continue;
                }
                let Ok(seal) = std::fs::symlink_metadata(format!("{path}/{MARKER_NAME}")) else {
                    continue;
                };
                let group = if by_name {
                    format!("{folder}/{source}")
                } else {
                    folder.to_owned()
                };
                let next = rustix::fs::open(&path, DIRECTORY_FLAGS, Mode::empty())
                    .ok()
                    .and_then(next_entry);
                groups.entry(group).or_default().push(Copy {
                    sealed: (seal.ctime(), seal.ctime_nsec()),
                    path,
                    next,
                });
            }
            projects
        };
        for project in collect(base, true) {
            let nested = collect(&project, false);
            if project.strip_prefix(base) == Some("/offroot") {
                for project in nested {
                    collect(&project, false);
                }
            }
        }

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("read the clock")?
            .as_secs();
        let oldest = i64::try_from(now.saturating_sub(newer_than_secs))?;
        let mut pairs = Vec::new();
        for copies in groups.values_mut() {
            copies
                .sort_by(|left, right| (left.sealed, &left.path).cmp(&(right.sealed, &right.path)));
            let open: Vec<&[Copy]> = copies
                .windows(2)
                .filter(|pair| pair[1].next.is_some() && pair[1].sealed.0 >= oldest)
                .collect();
            let started = open.iter().any(|pair| pair[1].next != Some(0));
            for pair in open {
                pairs.push((started, pair[1].sealed, &pair[1].path, &pair[0].path));
            }
        }
        pairs.sort();
        let lines: Vec<String> = pairs
            .iter()
            .map(|(_, _, copy, earlier)| format!("RCH_SOURCE_PAIR {copy} {earlier}"))
            .collect();
        Ok(lines.join("\n"))
    }

    /// What one [`share`] did.
    #[derive(Debug, Default, PartialEq, Eq)]
    struct Sharing {
        files: u64,
        kib: u64,
        /// Files and folders left alone because one of the two copies refused
        /// access, and files that one step is too short for.
        refused: u64,
        /// The whole copy was compared, so no later pass looks at it again.
        complete: bool,
    }

    impl Sharing {
        fn report(&self) -> String {
            format!(
                "RCH_SOURCE_SHARED files={} kib={} refused={} complete={}",
                self.files,
                self.kib,
                self.refused,
                if self.complete { "yes" } else { "no" }
            )
        }
    }

    /// Open a copy by its literal path and check that its seal names it.
    fn open_retained(path: &str) -> Result<OwnedFd> {
        ensure!(literal(path), "invalid retained path");
        let (parent, name) = path.rsplit_once('/').context("invalid retained path")?;
        let (_, identity) = retained_name(name).context("not the name of a retained copy")?;
        let parent = Parent::open(parent, false)?.context("the copy has no parent folder")?;
        let copy = owned_directory(parent.descriptor(), name)?;
        let seal = rustix::fs::readlinkat(&copy, MARKER_NAME, Vec::new())
            .context("read the seal of the copy")?;
        ensure!(
            seal.as_bytes()
                .starts_with(format!("rch-retention-v1:{identity}:").as_bytes()),
            "the seal of the copy names another identity"
        );
        Ok(copy)
    }

    /// Replace files of `copy` by hard links to the files of `earlier` that have
    /// the same path, content, mode and owner. The caller holds the claim on
    /// `copy` and has checked that nothing uses either of them: from then on, a
    /// write to a shared file would change both.
    ///
    /// A step that ends early leaves two complete copies. After `limit` it also
    /// records how far it came, and the next step goes on there. Every step gets
    /// past at least one entry.
    fn share(copy: &str, earlier: &str, limit: Duration) -> Result<Sharing> {
        ensure!(copy != earlier, "a copy cannot share files with itself");
        let (mine, theirs) = (open_retained(copy)?, open_retained(earlier)?);
        let Some(start) = next_entry(&mine) else {
            return Ok(Sharing {
                complete: true,
                ..Sharing::default()
            });
        };
        let mut pass = SharePass {
            sharing: Sharing::default(),
            deadline: Instant::now() + limit,
            start,
            entries: 0,
            advanced: false,
            stopped_at: None,
            buffers: [vec![0; 128 * 1024], vec![0; 128 * 1024]],
        };
        let earlier_root = rustix::fs::fstat(&theirs)?;
        pass.directory(&mine, &theirs, 0)
            .context("share the files of two copies")?;
        let done = match pass.stopped_at {
            Some(number) => number.to_string(),
            // An earlier copy that is gone may have lost files before their turn.
            None if open_retained(earlier)
                .and_then(|again| Ok(same_inode(&rustix::fs::fstat(&again)?, &earlier_root)))
                .unwrap_or(false) =>
            {
                pass.sharing.complete = true;
                "all".to_owned()
            }
            None => return Ok(pass.sharing),
        };
        rustix::fs::fsetxattr(
            &mine,
            SHARED_ATTRIBUTE,
            done.as_bytes(),
            XattrFlags::empty(),
        )
        .context("record how far the copy was compared")?;
        Ok(pass.sharing)
    }

    /// One step through a copy. Its entries are numbered folder by folder, in the
    /// order of their names. Nothing changes a sealed copy, so the numbers stay.
    /// If its earlier copy is gone, another one can have more or fewer folders to
    /// look into. Files may be passed over then, which only saves less.
    struct SharePass {
        sharing: Sharing,
        deadline: Instant,
        /// Earlier steps are done with the entries before this one.
        start: u64,
        /// The number of the next entry.
        entries: u64,
        /// This step has begun an entry of its own.
        advanced: bool,
        /// The entry that the deadline kept this step from.
        stopped_at: Option<u64>,
        buffers: [Vec<u8>; 2],
    }

    impl SharePass {
        fn directory(
            &mut self,
            mine: &OwnedFd,
            theirs: &OwnedFd,
            depth: usize,
        ) -> rustix::io::Result<()> {
            let mut names: Vec<CString> = Vec::new();
            for entry in Dir::read_from(mine)? {
                names.push(entry?.file_name().to_owned());
            }
            names.sort_unstable();
            let info = |folder: &OwnedFd, name: &CStr| {
                rustix::fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)
            };
            // A killed step can leave its second name for a file of `theirs`. With
            // any other file of this name, the links of this folder are refused.
            if let Ok(left) = info(mine, SHARE_LINK)
                && names
                    .iter()
                    .any(|name| info(theirs, name).is_ok_and(|file| same_inode(&file, &left)))
            {
                rustix::fs::unlinkat(mine, SHARE_LINK, AtFlags::empty())?;
            }
            for name in &names {
                // rch's own folders hold build output, not sources. A link renews
                // the change time of a file, and for `.sbh-protect` that time
                // decides whether the copy is ever removed.
                let bytes = name.to_bytes();
                if matches!(bytes, b"." | b".." | b".sbh-protect") || bytes.starts_with(b".rch-") {
                    continue;
                }
                let number = self.entries;
                self.entries += 1;
                match self.entry(mine, theirs, name, number, depth) {
                    // Gone, closed to this login, or on another mount.
                    Err(
                        Errno::ACCESS
                        | Errno::PERM
                        | Errno::NOENT
                        | Errno::LOOP
                        | Errno::MLINK
                        | Errno::EXIST
                        | Errno::XDEV,
                    ) => self.sharing.refused += 1,
                    // Any other error, such as a full or failing disk, ends the step.
                    other => other?,
                }
                if self.stopped_at.is_some() {
                    break;
                }
            }
            Ok(())
        }

        fn entry(
            &mut self,
            mine: &OwnedFd,
            theirs: &OwnedFd,
            name: &CStr,
            number: u64,
            depth: usize,
        ) -> rustix::io::Result<()> {
            let my_info = rustix::fs::statat(mine, name, AtFlags::SYMLINK_NOFOLLOW)?;
            let kind = FileType::from_raw_mode(my_info.st_mode);
            let mut first = false;
            if number >= self.start {
                first = !self.advanced;
                if !first && Instant::now() >= self.deadline {
                    self.stopped_at = Some(number);
                    return Ok(());
                }
                self.advanced = true;
            } else if kind != FileType::Directory {
                return Ok(());
            }
            let their_info = match rustix::fs::statat(theirs, name, AtFlags::SYMLINK_NOFOLLOW) {
                Err(Errno::NOENT) => return Ok(()),
                info => info?,
            };
            if my_info.st_dev != their_info.st_dev
                || my_info.st_ino == their_info.st_ino
                || kind != FileType::from_raw_mode(their_info.st_mode)
            {
                return Ok(());
            }
            if kind == FileType::Directory && depth < SHARE_MAX_DEPTH {
                let open = |parent: &OwnedFd| {
                    rustix::fs::openat(parent, name, DIRECTORY_FLAGS, Mode::empty())
                };
                return self.directory(&open(mine)?, &open(theirs)?, depth + 1);
            }
            if kind == FileType::RegularFile {
                match self.file(mine, theirs, name, &my_info, &their_info)? {
                    Some(true) => {
                        self.sharing.files += 1;
                        self.sharing.kib += my_info.st_blocks as u64 / 2;
                    }
                    Some(false) => {}
                    // A whole step is too short for this file, and so is the next.
                    None if first => self.sharing.refused += 1,
                    None => self.stopped_at = Some(number),
                }
            }
            Ok(())
        }

        /// Whether the file `name` of `mine` is now the file of `theirs`. `None`
        /// if the deadline came before the end of its content.
        fn file(
            &mut self,
            mine: &OwnedFd,
            theirs: &OwnedFd,
            name: &CStr,
            my_info: &Stat,
            their_info: &Stat,
        ) -> rustix::io::Result<Option<bool>> {
            if my_info.st_size == 0
                || my_info.st_size != their_info.st_size
                || my_info.st_mode != their_info.st_mode
                || my_info.st_uid != their_info.st_uid
                || my_info.st_gid != their_info.st_gid
                || my_info.st_nlink != 1
                || their_info.st_nlink >= SHARE_MAX_LINKS.into()
            {
                return Ok(Some(false));
            }
            match self.same_content(mine, theirs, name)? {
                Some(true) => {}
                other => return Ok(other),
            }
            let unchanged = |folder: &OwnedFd, before: &Stat| {
                let now = rustix::fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)?;
                Ok::<_, Errno>(
                    same_inode(&now, before)
                        && now.st_size == before.st_size
                        && now.st_mode == before.st_mode
                        && now.st_mtime == before.st_mtime
                        && now.st_mtime_nsec == before.st_mtime_nsec,
                )
            };
            if !unchanged(mine, my_info)? || !unchanged(theirs, their_info)? {
                return Ok(Some(false));
            }
            rustix::fs::linkat(theirs, name, mine, SHARE_LINK, AtFlags::empty())?;
            let linked = rustix::fs::statat(mine, SHARE_LINK, AtFlags::SYMLINK_NOFOLLOW)?;
            if !same_inode(&linked, their_info) {
                rustix::fs::unlinkat(mine, SHARE_LINK, AtFlags::empty())?;
                return Ok(Some(false));
            }
            if let Err(error) = rustix::fs::renameat(mine, SHARE_LINK, mine, name) {
                rustix::fs::unlinkat(mine, SHARE_LINK, AtFlags::empty())?;
                return Err(error);
            }
            Ok(Some(true))
        }

        fn same_content(
            &mut self,
            mine: &OwnedFd,
            theirs: &OwnedFd,
            name: &CStr,
        ) -> rustix::io::Result<Option<bool>> {
            let open = |folder: &OwnedFd| {
                rustix::fs::openat(
                    folder,
                    name,
                    OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
            };
            let (mine, theirs) = (open(mine)?, open(theirs)?);
            let [my_buffer, their_buffer] = &mut self.buffers;
            let same = loop {
                let (my_length, their_length) =
                    (fill(&mine, my_buffer)?, fill(&theirs, their_buffer)?);
                if my_buffer[..my_length] != their_buffer[..their_length] {
                    break Some(false);
                }
                if my_length < my_buffer.len() {
                    break Some(true);
                }
                if Instant::now() >= self.deadline {
                    break None;
                }
            };
            // Nothing reads these copies again; leave the memory to the builds.
            for file in [&mine, &theirs] {
                let _ = rustix::fs::fadvise(file, 0, None, Advice::DontNeed);
            }
            Ok(same)
        }
    }

    /// Read until `buffer` is full or the file ends.
    fn fill(file: &OwnedFd, buffer: &mut [u8]) -> rustix::io::Result<usize> {
        let mut length = 0;
        while length < buffer.len() {
            match rustix::io::retry_on_intr(|| rustix::io::read(file, &mut buffer[length..]))? {
                0 => break,
                read => length += read,
            }
        }
        Ok(length)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
        use std::path::{Path, PathBuf};

        const IDENTITY: &str = "1234567890abcdef1234567890abcdef";

        struct Fixture {
            _owner: tempfile::TempDir,
            parent: PathBuf,
            source: PathBuf,
            retained: PathBuf,
        }

        impl Fixture {
            fn new() -> Self {
                let owner = tempfile::tempdir().unwrap();
                let parent = owner.path().join("parent");
                std::fs::create_dir(&parent).unwrap();
                Self {
                    _owner: owner,
                    source: parent.join("source ' \" α 😀"),
                    retained: parent.join("retained ' \" α 😀"),
                    parent,
                }
            }

            fn request(&self, allow_absent: bool) -> Request<'_> {
                Request::new(
                    self.source.to_str().unwrap(),
                    self.retained.to_str().unwrap(),
                    IDENTITY,
                    if allow_absent { "1" } else { "0" },
                )
                .unwrap()
            }

            fn create_source(&self) {
                std::fs::create_dir(&self.source).unwrap();
                std::fs::write(self.source.join("input"), b"\0source bytes\xff\n").unwrap();
            }
        }

        #[test]
        fn capability_checks_the_real_no_replace_syscall_and_exact_arguments() {
            assert_eq!(run(&["probe".into()]).unwrap(), PROBE_REPLY);
            for arguments in [
                vec![],
                vec!["probe".into(), "extra".into()],
                vec!["retain".into()],
            ] {
                assert!(run(&arguments).is_err());
            }
        }

        #[test]
        fn paths_identity_and_absence_policy_are_literal() {
            for source in [
                "/",
                "relative",
                "/x/",
                "/a/./x",
                "/a/../x",
                "/a//x",
                "/a/x\n",
                "/a/x\u{0085}",
                "/a/x\\y",
                "/other/x",
                "/a/retained",
            ] {
                assert!(Request::new(source, "/a/retained", IDENTITY, "0").is_err());
            }
            for identity in [
                "",
                "short",
                "1234567890ABCDEF1234567890ABCDEF",
                "g234567890abcdef1234567890abcdef",
            ] {
                assert!(Request::new("/a/source", "/a/retained", identity, "0").is_err());
            }
            for policy in ["", "true", "2", "01"] {
                assert!(Request::new("/a/source", "/a/retained", IDENTITY, policy).is_err());
            }
        }

        #[test]
        fn marker_hash_preserves_ascii_json_and_surrogate_pair_encoding() {
            let request =
                Request::new("/a/source α 😀 \"", "/a/retained α 😀 \"", IDENTITY, "0").unwrap();
            let preimage = r#"["rch.source_retention.v1","1234567890abcdef1234567890abcdef","/a/source \u03b1 \ud83d\ude00 \"","/a/retained \u03b1 \ud83d\ude00 \""]"#;
            let hash = Sha256::digest(preimage.as_bytes())
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>();
            assert_eq!(
                marker_value(&request),
                format!("rch-retention-v1:{IDENTITY}:{hash}"),
            );
        }

        #[test]
        fn retention_moves_the_exact_tree_preserves_bytes_and_reconciles_retries() {
            capability().unwrap();
            let fixture = Fixture::new();
            fixture.create_source();
            let file = fixture.source.join("input");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o751)).unwrap();
            std::fs::hard_link(&file, fixture.source.join("hardlink")).unwrap();
            symlink("input", fixture.source.join("link")).unwrap();
            symlink("../missing", fixture.source.join("dangling")).unwrap();
            let before = std::fs::metadata(&file).unwrap();
            let source_inode = std::fs::metadata(&fixture.source).unwrap().ino();
            for _ in 0..2 {
                assert_eq!(
                    retain(&fixture.request(false), |_| Ok(())).unwrap(),
                    RETAINED_REPLY
                );
                assert!(!fixture.source.exists());
                assert_eq!(
                    std::fs::metadata(&fixture.retained).unwrap().ino(),
                    source_inode
                );
                assert_eq!(
                    std::fs::read(fixture.retained.join("input")).unwrap(),
                    b"\0source bytes\xff\n"
                );
                let after = std::fs::metadata(fixture.retained.join("input")).unwrap();
                assert_eq!(
                    (
                        after.dev(),
                        after.ino(),
                        after.mode(),
                        after.nlink(),
                        after.mtime(),
                        after.mtime_nsec()
                    ),
                    (
                        before.dev(),
                        before.ino(),
                        before.mode(),
                        before.nlink(),
                        before.mtime(),
                        before.mtime_nsec()
                    ),
                );
                assert_eq!(
                    std::fs::metadata(fixture.retained.join("hardlink"))
                        .unwrap()
                        .ino(),
                    before.ino()
                );
                assert_eq!(
                    std::fs::read_link(fixture.retained.join("link")).unwrap(),
                    Path::new("input")
                );
                assert_eq!(
                    std::fs::read_link(fixture.retained.join("dangling")).unwrap(),
                    Path::new("../missing")
                );
            }
            std::fs::rename(&fixture.retained, &fixture.source).unwrap();
            assert_eq!(
                retain(&fixture.request(false), |_| Ok(())).unwrap(),
                RETAINED_REPLY
            );
            let foreign = Request::new(
                fixture.source.to_str().unwrap(),
                fixture.retained.to_str().unwrap(),
                "abcdef1234567890abcdef1234567890",
                "0",
            )
            .unwrap();
            assert!(retain(&foreign, |_| Ok(())).is_err());
            assert_eq!(
                std::fs::metadata(&fixture.retained).unwrap().ino(),
                source_inode
            );
        }

        #[test]
        fn absence_requires_explicit_policy_and_never_follows_parent_or_leaf_links() {
            let fixture = Fixture::new();
            assert!(retain(&fixture.request(false), |_| Ok(())).is_err());
            assert_eq!(
                retain(&fixture.request(true), |_| Ok(())).unwrap(),
                ABSENT_REPLY
            );
            let missing = fixture.parent.join("missing");
            let source = missing.join("source");
            let retained = missing.join("retained");
            let absent = Request::new(
                source.to_str().unwrap(),
                retained.to_str().unwrap(),
                IDENTITY,
                "1",
            )
            .unwrap();
            assert_eq!(retain(&absent, |_| Ok(())).unwrap(), ABSENT_REPLY);
            assert!(!missing.exists());
            symlink(&fixture.parent, &missing).unwrap();
            assert!(retain(&absent, |_| Ok(())).is_err());
            symlink("nonexistent", &fixture.source).unwrap();
            assert!(retain(&fixture.request(true), |_| Ok(())).is_err());
            assert!(fixture.source.is_symlink());
        }

        #[test]
        fn conflicting_destinations_and_markers_are_preserved() {
            for kind in ["directory", "file", "symlink"] {
                let fixture = Fixture::new();
                fixture.create_source();
                match kind {
                    "directory" => std::fs::create_dir(&fixture.retained).unwrap(),
                    "file" => std::fs::write(&fixture.retained, b"foreign retained").unwrap(),
                    _ => symlink("nonexistent", &fixture.retained).unwrap(),
                }
                assert!(retain(&fixture.request(false), |_| Ok(())).is_err());
                assert_eq!(
                    std::fs::read(fixture.source.join("input")).unwrap(),
                    b"\0source bytes\xff\n"
                );
                assert!(std::fs::symlink_metadata(fixture.source.join(MARKER_NAME)).is_err());
                assert!(std::fs::symlink_metadata(&fixture.retained).is_ok());
            }
            for link in [false, true] {
                let fixture = Fixture::new();
                fixture.create_source();
                let marker = fixture.source.join(MARKER_NAME);
                if link {
                    symlink("foreign marker", &marker).unwrap();
                } else {
                    std::fs::write(&marker, b"foreign marker").unwrap();
                }
                assert!(retain(&fixture.request(false), |_| Ok(())).is_err());
                assert!(fixture.source.is_dir());
                assert!(!fixture.retained.exists());
                if link {
                    assert_eq!(
                        std::fs::read_link(marker).unwrap(),
                        Path::new("foreign marker")
                    );
                } else {
                    assert_eq!(std::fs::read(marker).unwrap(), b"foreign marker");
                }
            }
        }

        #[test]
        fn destination_created_at_rename_boundary_is_never_replaced() {
            capability().unwrap();
            let fixture = Fixture::new();
            fixture.create_source();
            let error = retain(&fixture.request(false), |event| {
                if event == Observation::BeforeRename {
                    std::fs::create_dir(&fixture.retained)?;
                    std::fs::write(fixture.retained.join("peer"), b"peer tree")?;
                }
                Ok(())
            })
            .unwrap_err();
            assert!(
                error.to_string().contains("no-replace rename refused"),
                "{error:#}"
            );
            assert_eq!(
                std::fs::read(fixture.retained.join("peer")).unwrap(),
                b"peer tree"
            );
            assert_eq!(
                std::fs::read(fixture.source.join("input")).unwrap(),
                b"\0source bytes\xff\n"
            );
        }

        #[test]
        fn substituted_sources_parents_and_completed_names_never_acknowledge() {
            for stage in [
                Observation::MarkerSealed,
                Observation::BeforeRename,
                Observation::Renamed,
            ] {
                let fixture = Fixture::new();
                fixture.create_source();
                let moved = fixture._owner.path().join("retained-evidence");
                assert!(
                    retain(&fixture.request(false), |event| {
                        if event == stage {
                            let name = match stage {
                                Observation::MarkerSealed => &fixture.source,
                                Observation::BeforeRename => &fixture.parent,
                                Observation::Renamed => &fixture.retained,
                                _ => unreachable!(),
                            };
                            std::fs::rename(name, &moved)?;
                            std::fs::create_dir(name)?;
                        }
                        Ok(())
                    })
                    .is_err(),
                    "{stage:?}"
                );
                assert!(moved.is_dir());
            }
            let fixture = Fixture::new();
            fixture.create_source();
            assert_eq!(
                retain(&fixture.request(false), |_| Ok(())).unwrap(),
                RETAINED_REPLY
            );
            assert!(
                retain(&fixture.request(false), |event| {
                    if event == Observation::Reconcile {
                        std::fs::create_dir(&fixture.source)?;
                    }
                    Ok(())
                })
                .is_err()
            );
            assert!(fixture.retained.join("input").is_file());
        }
    }
}
