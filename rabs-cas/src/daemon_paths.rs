//! Filesystem choices shared by the store owner and its operator clients.
//! Resolving a path never creates a directory, mounts a store or contacts a peer.

use std::env;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

fn home() -> io::Result<Option<PathBuf>> {
    let path = env::var_os("HOME").map(PathBuf::from);
    if path.as_ref().is_some_and(|home| !home.is_absolute()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HOME must be an absolute directory",
        ));
    }
    Ok(path)
}

/// Match worker preparation. An explicit state directory never falls through
/// to HOME, even if it cannot be represented as UTF-8.
///
/// # Errors
/// Refuses missing or relative implicit roots. The daemon and an operator
/// may have different working directories.
pub fn state_directory() -> io::Result<PathBuf> {
    if let Some(state) = env::var_os("RABS_STATE_DIR").map(PathBuf::from) {
        if !state.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "RABS_STATE_DIR must be an absolute directory",
            ));
        }
        return Ok(state);
    }
    home()?
        .map(|home| home.join(".cache/rch/rabs-state"))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "an absolute HOME or RABS_STATE_DIR is required",
            )
        })
}

/// Open a daemon configuration or operator payload. Follow links to ordinary
/// files, including managed configuration links. Check the actual descriptor
/// before reading so a replacement cannot introduce a pipe or device.
///
/// # Errors
/// Returns the open error or rejects a nonregular input.
pub fn open_operator_input(path: &Path) -> io::Result<std::fs::File> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "expected a regular file");
    // A blocking open of a FIFO would wait for a writer before we could
    // inspect its type. These are the platforms with a rustix dependency.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK | OFlags::NOCTTY;
        std::fs::File::from(open(path, flags, Mode::empty())?)
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let file = {
        if !path.metadata()?.is_file() {
            return Err(invalid());
        }
        std::fs::File::open(path)?
    };
    if !file.metadata()?.is_file() {
        return Err(invalid());
    }
    Ok(file)
}

/// Read the optional configuration before applying environment overrides.
/// Profile-driven commands can run without HOME or a daemon configuration.
///
/// # Errors
/// An unreadable policy or a dangling file symlink must never silently
/// downgrade required release authorization to advisory.
pub fn read_config() -> Result<Option<String>, String> {
    let path = match env::var_os("RABS_CONFIG") {
        Some(path) if path.is_empty() => return Err("RABS_CONFIG must not be empty".into()),
        Some(path) => PathBuf::from(path),
        None => match home().map_err(|error| error.to_string())? {
            Some(home) => home.join(".config/rch/config.toml"),
            None => return Ok(None),
        },
    };
    let config_error = |error| format!("cannot read RABS config {}: {error}", path.display());
    match open_operator_input(&path) {
        Ok(mut file) => {
            let mut text = String::new();
            file.read_to_string(&mut text).map_err(config_error)?;
            Ok(Some(text))
        }
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                && std::fs::symlink_metadata(&path)
                    .is_err_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(config_error(error)),
    }
}

/// Resolve the daemon's socket for startup and fleet diagnostics. The v1
/// configuration response carries this path as a JSON string.
///
/// # Errors
/// Refuses empty paths and paths that cannot round-trip through the protocol.
pub fn socket_path(configured: Option<&str>) -> Result<String, String> {
    let socket = match env::var("RABS_SOCKET_PATH") {
        Ok(path) => path,
        Err(env::VarError::NotUnicode(_)) => {
            return Err("RABS_SOCKET_PATH must be valid UTF-8".into());
        }
        Err(env::VarError::NotPresent) => match configured {
            Some(path) => path.to_owned(),
            None => home()
                .map_err(|error| error.to_string())?
                .unwrap_or_else(|| PathBuf::from("/tmp"))
                .join(".cache/rch/rabsd.sock")
                .into_os_string()
                .into_string()
                .map_err(|_| "set RABS_SOCKET_PATH to a valid UTF-8 path")?,
        },
    };
    if socket.is_empty() {
        return Err("RABS_SOCKET_PATH or rabs.socket_path must not be empty".into());
    }
    Ok(socket)
}
