//! Fixture files for the native process tests.

use std::fs::{OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

/// Create `path`, which must not exist, with exactly `mode`.
///
/// A child process writes programs. While this process held the write
/// descriptor, a sibling test's fork would inherit it until its own exec, and
/// running the program in that window fails with `ETXTBSY`.
#[track_caller]
pub fn new_file(path: &Path, bytes: &[u8], mode: u32) {
    if mode & 0o111 != 0 {
        let mut writer = Command::new("/bin/sh")
            .args([
                "-c",
                "set -C && cat > \"$1\" && chmod \"$2\" \"$1\"",
                "new-file",
            ])
            .arg(path)
            .arg(format!("{mode:o}"))
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        // The temporary closes the pipe at the end of this statement.
        writer.stdin.take().unwrap().write_all(bytes).unwrap();
        let status = writer.wait().unwrap();
        assert!(status.success(), "write {}: {status}", path.display());
        return;
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.set_permissions(Permissions::from_mode(mode)).unwrap();
}
