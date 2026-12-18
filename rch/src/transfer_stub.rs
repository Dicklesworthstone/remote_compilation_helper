//! Windows/non-Unix stub for the transfer module.
//!
//! The full transfer pipeline depends on SSH and rsync which are Unix-only.
//! This stub provides the cross-platform utility functions that other modules
//! need (project ID extraction, .rchignore parsing) without pulling in any
//! Unix dependencies.

use std::path::Path;
use tokio::io::{AsyncRead, AsyncReadExt};

/// The remote worker's OS family, derived exactly as the Unix transfer module
/// does from the worker's declared `os`. CLI commands that inspect or refuse
/// Windows workers need it on every client platform.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WorkerPlatform {
    #[default]
    Posix,
    Windows,
}

impl WorkerPlatform {
    #[must_use]
    pub fn from_worker(worker: &rch_common::WorkerConfig) -> Self {
        match rch_common::declared_os(&worker.tags).as_deref() {
            Some("windows") => Self::Windows,
            _ => Self::Posix,
        }
    }

    #[must_use]
    pub(crate) fn is_windows(self) -> bool {
        matches!(self, Self::Windows)
    }
}

pub(crate) use rch_common::gc_roots::WINDOWS_REMOTE_BASE as WINDOWS_DEFAULT_REMOTE_BASE;

/// The Unix transfer module's bounded reader. `rch update` probes an installed
/// binary's version with it on every platform.
pub(crate) async fn read_bounded_output_stream<R>(
    mut reader: R,
    max_bytes: usize,
) -> std::io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut output = Vec::new();
    let mut chunk = vec![0_u8; 16 * 1024];
    loop {
        let read = reader.read(&mut chunk).await?;
        if read == 0 {
            return Ok(output);
        }
        let next_len = output.len().checked_add(read).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "command output size overflow",
            )
        })?;
        if next_len > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("command output exceeded {max_bytes} bytes"),
            ));
        }
        output.extend_from_slice(&chunk[..read]);
    }
}

/// Parse a `.rchignore` file into a list of exclude patterns.
///
/// Format:
/// - One pattern per line
/// - Lines starting with # are comments
/// - Empty lines and whitespace-only lines are ignored
/// - Leading/trailing whitespace is trimmed from patterns
///
/// Note: Unlike .gitignore, negation patterns (starting with !) are not
/// supported and will be treated as literal patterns.
pub fn parse_rchignore(path: &Path) -> std::io::Result<Vec<String>> {
    let content = std::fs::read_to_string(path)?;
    Ok(parse_rchignore_content(&content))
}

/// Parse .rchignore content (for testing).
pub fn parse_rchignore_content(content: &str) -> Vec<String> {
    content
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.to_string())
        .collect()
}

/// Validate a project identifier for safe use in file paths.
fn sanitize_project_id(name: &str) -> String {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.starts_with('-')
    {
        return "unknown".to_string();
    }

    let is_safe = name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        && !name.starts_with('.');

    if is_safe {
        name.to_string()
    } else {
        let sanitized: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.' {
                    c
                } else {
                    '_'
                }
            })
            .collect();

        let result = sanitized.trim_start_matches('.');
        if result.is_empty() {
            "unknown".to_string()
        } else {
            result.to_string()
        }
    }
}

/// Get the project identifier from a path.
///
/// Extracts the directory name and sanitizes it for safe use in remote paths.
/// Returns "unknown" if the path is invalid or the name contains dangerous characters.
pub fn project_id_from_path(path: &Path) -> String {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("unknown");

    sanitize_project_id(name)
}
