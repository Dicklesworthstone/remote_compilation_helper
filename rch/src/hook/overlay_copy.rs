//! A private copy of the files a clean-overlay build selected (bd-epclq).
//!
//! A build can wait hours for a worker. After admission everything reads this
//! copy, so an edit to the checkout neither ends the build nor reaches it.

use anyhow::Context as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

/// `rch exec` ends through `process::exit`, which drops nothing.
static REMOVE_ON_EXIT: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// Have [`exit_process`] remove a private temporary folder of this client.
pub(super) fn remove_on_exit(folder: PathBuf) {
    REMOVE_ON_EXIT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(folder);
}

/// Leave the process without leaving a private folder behind. A killed client
/// cannot do this; the next clean-overlay upload removes its folders.
pub(super) fn exit_process(code: i32) -> ! {
    let folders = std::mem::take(
        &mut *REMOVE_ON_EXIT
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
    );
    for folder in folders {
        let _ = std::fs::remove_dir_all(folder);
    }
    std::process::exit(code)
}

/// Removed with its last clone.
#[derive(Debug, Clone)]
pub(super) struct OverlayCopy {
    _directory: Arc<tempfile::TempDir>,
    root: PathBuf,
}

/// Where the bytes are kept is no part of what was selected; the fingerprint
/// next to it is.
impl PartialEq for OverlayCopy {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}
impl Eq for OverlayCopy {}

impl OverlayCopy {
    /// Copy `selected` (relative to `project_root`, none of them deleted) with
    /// modes and times: the upload sends both. The caller fingerprints the
    /// copy, never the checkout, so the two cannot differ.
    pub(super) fn capture(project_root: &Path, selected: &[PathBuf]) -> anyhow::Result<Self> {
        // tempfile leaves a folder's mode to the umask: 0775 on many hosts.
        let directory = tempfile::Builder::new()
            .prefix(&crate::transfer::clean_overlay_copy_prefix())
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .context("create a private folder for the selected clean-overlay files")?;
        let private = std::fs::canonicalize(directory.path())?;
        remove_on_exit(private.clone());
        // Only the outer folder is closed to other users. The tree inside has
        // the checkout's modes, which rsync applies to the worker's root too.
        let root = private.join("source");
        let mut folders = Vec::new();
        copy_folder(project_root, Path::new(""), &root, &mut folders)?;
        for relative in selected {
            if selected
                .iter()
                .any(|outer| outer != relative && relative.starts_with(outer))
            {
                continue;
            }
            super::validate_clean_overlay_live_path(project_root, relative)?;
            let mut parent = PathBuf::new();
            for component in relative.parent().into_iter().flat_map(Path::components) {
                parent.push(component);
                if !root.join(&parent).is_dir() {
                    copy_folder(project_root, &parent, &root, &mut folders)?;
                }
            }
            copy_entry(project_root, relative, &root, &mut folders)?;
            super::validate_clean_overlay_live_path(project_root, relative)?;
        }
        // Last, because filling a folder changes its time. The owner keeps full
        // access to every folder, or a read-only one could not be removed.
        for (folder, metadata) in folders.iter().rev() {
            let mode = metadata.permissions().mode() | 0o700;
            apply_mode_and_time(folder, metadata, mode)?;
        }
        Ok(Self {
            _directory: Arc::new(directory),
            root,
        })
    }

    pub(super) fn root(&self) -> &Path {
        &self.root
    }
}

type CopiedFolder = (PathBuf, std::fs::Metadata);

fn copy_folder(
    from: &Path,
    relative: &Path,
    to: &Path,
    folders: &mut Vec<CopiedFolder>,
) -> anyhow::Result<()> {
    let metadata = std::fs::metadata(from.join(relative))?;
    let target = to.join(relative);
    std::fs::create_dir(&target)
        .with_context(|| format!("create folder for {}", relative.display()))?;
    folders.push((target, metadata));
    Ok(())
}

fn copy_entry(
    from: &Path,
    relative: &Path,
    to: &Path,
    folders: &mut Vec<CopiedFolder>,
) -> anyhow::Result<()> {
    // Only for failed reads and writes. A refusal below names its own reason.
    let context = || format!("copy clean-overlay input {}", relative.display());
    let source = from.join(relative);
    let metadata = std::fs::symlink_metadata(&source).with_context(context)?;
    if metadata.file_type().is_symlink() {
        anyhow::bail!(
            "clean-overlay overlays do not support symlinks: {}",
            relative.display()
        );
    }
    if metadata.is_dir() {
        copy_folder(from, relative, to, folders)?;
        for entry in std::fs::read_dir(&source).with_context(context)? {
            let name = entry.with_context(context)?.file_name();
            copy_entry(from, &relative.join(name), to, folders)?;
        }
        return Ok(());
    }
    anyhow::ensure!(
        metadata.is_file(),
        "clean-overlay path has unsupported file type: {}",
        relative.display()
    );
    let target = to.join(relative);
    // The temp folder may ignore case where the checkout does not.
    anyhow::ensure!(
        target.symlink_metadata().is_err(),
        "clean-overlay paths differ only by case: {}",
        relative.display()
    );
    std::fs::copy(&source, &target).with_context(context)?;
    apply_mode_and_time(&target, &metadata, metadata.permissions().mode()).with_context(context)
}

fn apply_mode_and_time(
    target: &Path,
    metadata: &std::fs::Metadata,
    mode: u32,
) -> anyhow::Result<()> {
    std::fs::File::open(target)?.set_modified(metadata.modified()?)?;
    std::fs::set_permissions(target, std::fs::Permissions::from_mode(mode))?;
    Ok(())
}
