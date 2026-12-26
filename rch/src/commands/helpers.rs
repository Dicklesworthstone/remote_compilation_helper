//! Shared helper functions for RCH commands.

#[cfg(not(unix))]
use crate::error::PlatformError;
use crate::error::{DaemonError, SshError};
use anyhow::{Context, Result};
use rch_common::{RequiredRuntime, WorkerConfig, WorkerId};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
#[cfg(unix)]
use tokio::net::UnixStream;

#[cfg(unix)]
const DAEMON_COMMAND_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
#[cfg(unix)]
const DAEMON_COMMAND_IO_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(unix)]
const DAEMON_RESTART_ADMISSION_RESPONSE_TIMEOUT: Duration = Duration::from_secs(60);
#[cfg(unix)]
const DAEMON_CAPABILITIES_REFRESH_RESPONSE_TIMEOUT: Duration = Duration::from_secs(90);
/// A busy-worker cancellation can consume 60s before timing scale in the daemon.
/// Keep the completion response inside a larger client budget instead of abandoning
/// it at the ordinary 10s status-query deadline (issue #129).
#[cfg(unix)]
const DAEMON_CANCELLATION_RESPONSE_TIMEOUT: Duration = Duration::from_secs(75);
/// Allow time for scheduling overhead, slot release and report serialization
/// after accounting for the self-test's work.
#[cfg(unix)]
const DAEMON_SELF_TEST_RESPONSE_MARGIN_SECS: u64 = 60;
/// Hard ceiling on the self-test response timeout, so a pathological
/// `timeout=<huge>` query cannot wedge the client forever.
#[cfg(unix)]
const DAEMON_SELF_TEST_RESPONSE_TIMEOUT_CAP: Duration = Duration::from_secs(3600);
/// Fallback self-test budget when the `POST /self-test/run` request carries no
/// `timeout` param. Mirrors the CLI `--timeout` default (300s).
#[cfg(unix)]
const DAEMON_SELF_TEST_DEFAULT_TIMEOUT_SECS: u64 = 300;

/// Ask before an operator action that is hard to undo; "no" is the default.
///
/// Agents, CI jobs and scripts have no terminal to answer on. There
/// `dialoguer` only reports `IO error: not a terminal`, so name the flag that
/// answers the question. Every command that calls this has `--yes`.
pub(crate) fn confirm_or_explain_non_interactive(prompt: &str) -> Result<bool> {
    use std::io::IsTerminal;

    if !std::io::stdin().is_terminal() {
        anyhow::bail!(
            "'{prompt}' needs an answer, but stdin is not a terminal. Nothing was changed; \
             re-run with --yes to confirm"
        );
    }
    Ok(dialoguer::Confirm::new()
        .with_prompt(prompt)
        .default(false)
        .interact()?)
}

// ============================================================================
// Path helpers
// ============================================================================

/// Get the default socket path.
/// Uses XDG_RUNTIME_DIR if available, falls back to ~/.cache/rch/rch.sock, then /tmp/rch.sock.
#[cfg(test)]
pub fn default_socket_path() -> String {
    rch_common::default_socket_path()
}

/// Resolve the daemon socket path from the active RCH configuration.
///
/// Commands that talk to `rchd` must use this instead of the compiled-in
/// default; otherwise a custom `general.socket_path` can start the daemon on
/// one socket while hooks and status commands query another.
pub(crate) fn configured_socket_path() -> Result<String> {
    let config = crate::config::load_config()?;
    Ok(shellexpand::tilde(&config.general.socket_path).into_owned())
}

// ============================================================================
// Version extraction helpers
// ============================================================================

/// Extract all numeric components from a version string.
///
/// # Examples
/// ```
/// # use rch::commands::helpers::extract_version_numbers;
/// assert_eq!(extract_version_numbers("rustc 1.84.0-nightly"), vec![1, 84, 0]);
/// assert_eq!(extract_version_numbers("v22.3.1"), vec![22, 3, 1]);
/// ```
pub fn extract_version_numbers(version: &str) -> Vec<u64> {
    let mut numbers = Vec::new();
    let mut current: Option<u64> = None;
    for ch in version.chars() {
        if let Some(digit) = ch.to_digit(10) {
            let next = current
                .unwrap_or(0)
                .saturating_mul(10)
                .saturating_add(digit as u64);
            current = Some(next);
        } else if let Some(value) = current.take() {
            numbers.push(value);
        }
    }
    if let Some(value) = current {
        numbers.push(value);
    }
    numbers
}

/// Get the major version number from a version string.
pub fn major_version(version: &str) -> Option<u64> {
    extract_version_numbers(version).into_iter().next()
}

/// Get the major and minor version numbers from a version string.
pub fn major_minor_version(version: &str) -> Option<(u64, u64)> {
    let numbers = extract_version_numbers(version);
    if numbers.len() >= 2 {
        Some((numbers[0], numbers[1]))
    } else {
        None
    }
}

/// Check if two Rust version strings have mismatched major.minor versions.
pub fn rust_version_mismatch(local: &str, remote: &str) -> bool {
    match (major_minor_version(local), major_minor_version(remote)) {
        (Some((lmaj, lmin)), Some((rmaj, rmin))) => lmaj != rmaj || lmin != rmin,
        _ => false,
    }
}

/// Check if two version strings have mismatched major versions.
pub fn major_version_mismatch(local: &str, remote: &str) -> bool {
    match (major_version(local), major_version(remote)) {
        (Some(lmaj), Some(rmaj)) => lmaj != rmaj,
        _ => false,
    }
}

// ============================================================================
// Runtime helpers
// ============================================================================

/// Get a human-readable label for a required runtime.
pub fn runtime_label(runtime: &RequiredRuntime) -> &'static str {
    match runtime {
        RequiredRuntime::Rust => "rust",
        RequiredRuntime::Bun => "bun",
        RequiredRuntime::Node => "node",
        RequiredRuntime::Nix => "nix",
        RequiredRuntime::Go => "go",
        RequiredRuntime::Zig => "zig",
        RequiredRuntime::None => "none",
    }
}

// ============================================================================
// SSH helpers
// ============================================================================

/// Get the expanded SSH key path for a worker configuration.
pub fn ssh_key_path(worker: &WorkerConfig) -> PathBuf {
    ssh_key_path_from_identity(Some(worker.identity_file.as_str()))
}

/// Get the expanded SSH key path from an optional identity file string.
///
/// Defaults to `~/.ssh/id_rsa` if no identity file is provided.
pub fn ssh_key_path_from_identity(identity_file: Option<&str>) -> PathBuf {
    let path = identity_file.unwrap_or("~/.ssh/id_rsa");
    PathBuf::from(shellexpand::tilde(path).to_string())
}

/// Classify an SSH error based on the error message and context.
pub fn classify_ssh_error(
    worker: &WorkerConfig,
    err: &anyhow::Error,
    timeout: Duration,
) -> SshError {
    let key_path = ssh_key_path(worker);
    classify_ssh_error_message(
        &worker.host,
        &worker.user,
        key_path,
        &err.to_string(),
        timeout,
    )
}

/// Classify an SSH error from its message and connection details.
pub fn classify_ssh_error_message(
    host: &str,
    user: &str,
    key_path: PathBuf,
    message: &str,
    timeout: Duration,
) -> SshError {
    let message_lower = message.to_lowercase();

    if message_lower.contains("permission denied") || message_lower.contains("publickey") {
        return SshError::PermissionDenied {
            host: host.to_string(),
            user: user.to_string(),
            key_path: key_path.clone(),
        };
    }

    if message_lower.contains("connection refused") {
        return SshError::ConnectionRefused {
            host: host.to_string(),
            user: user.to_string(),
            key_path: key_path.clone(),
        };
    }

    if message_lower.contains("timed out") || message_lower.contains("timeout") {
        return SshError::ConnectionTimeout {
            host: host.to_string(),
            user: user.to_string(),
            key_path: key_path.clone(),
            timeout_secs: timeout.as_secs().max(1),
        };
    }

    if message_lower.contains("host key verification failed")
        || message_lower.contains("known_hosts")
    {
        return SshError::HostKeyVerificationFailed {
            host: host.to_string(),
            user: user.to_string(),
            key_path: key_path.clone(),
        };
    }

    if message_lower.contains("authentication agent")
        || (message_lower.contains("agent") && message_lower.contains("no identities"))
    {
        return SshError::AgentUnavailable {
            host: host.to_string(),
            user: user.to_string(),
            key_path: key_path.clone(),
        };
    }

    SshError::ConnectionFailed {
        host: host.to_string(),
        user: user.to_string(),
        key_path,
        message: message.to_string(),
    }
}

/// Format an SSH error as a diagnostic report string.
pub fn format_ssh_report(error: SshError) -> String {
    format!("{:?}", miette::Report::new(error))
}

/// Map an SSH error to a stable `ErrorCode` from the shared catalog so callers
/// can surface `"RCH-Exxx"` in structured output.
///
/// The `SshError` enum carries its own diagnostic annotation codes for the
/// miette report, but those are display-only. The `ErrorCode` catalog is the
/// authoritative identifier that downstream automation branches on.
pub fn ssh_error_code(error: &SshError) -> rch_common::ErrorCode {
    use rch_common::ErrorCode;
    match error {
        SshError::AuthFailed { .. }
        | SshError::PermissionDenied { .. }
        | SshError::AgentUnavailable { .. } => ErrorCode::SshAuthFailed,
        SshError::KeyNotFound { .. } | SshError::KeyInsecurePermissions { .. } => {
            ErrorCode::SshKeyError
        }
        SshError::HostKeyVerificationFailed { .. } => ErrorCode::SshHostKeyError,
        SshError::ConnectionTimeout { .. } => ErrorCode::NetworkTimeout,
        SshError::ConnectionRefused { .. } => ErrorCode::NetworkConnectionRefused,
        SshError::ChannelError { .. } => ErrorCode::SshSessionDropped,
        SshError::ConnectionFailed { .. }
        | SshError::CommandFailed { .. }
        | SshError::BinaryNotFound { .. }
        | SshError::ToolchainInstallFailed { .. }
        | SshError::RemotePermissionDenied { .. } => ErrorCode::SshConnectionFailed,
    }
}

// ============================================================================
// Text formatting helpers
// ============================================================================

/// Indent each line of text with a given prefix.
pub fn indent_lines(text: &str, prefix: &str) -> String {
    let mut out = String::new();
    for (idx, line) in text.lines().enumerate() {
        if idx > 0 {
            out.push('\n');
        }
        out.push_str(prefix);
        out.push_str(line);
    }
    out
}

/// Format a duration in seconds as a human-readable string.
pub fn humanize_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{}s", secs)
    } else if secs < 3600 {
        format!("{}m {}s", secs / 60, secs % 60)
    } else if secs < 86400 {
        format!("{}h {}m", secs / 3600, (secs % 3600) / 60)
    } else {
        format!("{}d {}h", secs / 86400, (secs % 86400) / 3600)
    }
}

/// URL percent-encoding for query parameters.
/// Optimized to avoid allocations by using direct hex conversion.
pub fn urlencoding_encode(s: &str) -> String {
    // Hex digits lookup table for zero-allocation encoding
    const HEX_DIGITS: &[u8; 16] = b"0123456789ABCDEF";

    let mut result = String::with_capacity(s.len() * 3);
    for byte in s.as_bytes() {
        match *byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                result.push(*byte as char);
            }
            _ => {
                result.push('%');
                result.push(HEX_DIGITS[(byte >> 4) as usize] as char);
                result.push(HEX_DIGITS[(byte & 0x0F) as usize] as char);
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn worker_policy_selects_only_an_exact_unambiguous_target_even_if_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let _config = TestConfigDirGuard::new(dir.path().to_owned());
        std::fs::write(
            dir.path().join("workers.toml"),
            "[[workers]]\nid='shared'\nhost='one'\n\
             [[workers]]\nid='shared'\nhost='two'\nenabled=false\n\
             [[workers]]\nid='parked'\nhost='three'\nuser='dev'\nenabled=false\n\
             os='linux'\nremote_base='/worker/storage'\n\
             [[workers]]\nid='broken'\nenabled=false\n",
        )
        .unwrap();
        for id in ["missing", "shared", "park", "broken", ""] {
            assert!(load_policy_worker(id).is_err(), "{id:?}");
        }
        let worker = load_policy_worker("parked").unwrap();
        assert_eq!(worker.host, "three");
        assert_eq!(worker.user, "dev");
        assert_eq!(worker.remote_base.as_deref(), Some("/worker/storage"));
        assert_eq!(
            rch_common::declared_os(&worker.tags).as_deref(),
            Some("linux")
        );
        for workers in [
            load_workers_from_config().unwrap(),
            load_setup_workers().unwrap(),
        ] {
            assert_eq!(workers.len(), 1);
            assert_eq!(workers[0].host, "one");
        }
    }

    #[test]
    fn setup_targets_refuse_ambiguous_or_unavailable_workers() {
        let dir = tempfile::tempdir().unwrap();
        let _config = TestConfigDirGuard::new(dir.path().to_owned());
        assert!(setup_targets(None, true).is_err());
        std::fs::write(
            dir.path().join("workers.toml"),
            "[[workers]]\nid='a'\nhost='one'\n[[workers]]\nid='b'\nhost='two'\n\
             [[workers]]\nid='parked'\nhost='three'\nenabled=false\n",
        )
        .unwrap();
        assert!(setup_targets(None, false).is_err());
        assert!(setup_targets(Some("a"), true).is_err());
        assert!(setup_targets(Some("parked"), false).is_err());
        assert!(setup_targets(Some("absent"), false).is_err());
        let selected = setup_targets(Some("b"), false).unwrap();
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].host, "two");
        assert_eq!(setup_targets(None, true).unwrap().len(), 2);
        std::fs::write(
            dir.path().join("workers.toml"),
            "[[workers]]\nid='a'\nhost='one'\n[[workers]]\nid='a'\nhost='two'\n",
        )
        .unwrap();
        assert!(setup_targets(Some("a"), false).is_err());
        assert!(setup_targets(None, true).is_err());
    }

    // ========================================================================
    // Version extraction tests
    // ========================================================================

    #[test]
    fn test_extract_version_numbers() {
        assert_eq!(
            extract_version_numbers("rustc 1.84.0-nightly"),
            vec![1, 84, 0]
        );
        assert_eq!(extract_version_numbers("v22.3.1"), vec![22, 3, 1]);
        assert_eq!(extract_version_numbers("1.0"), vec![1, 0]);
        assert_eq!(extract_version_numbers("no numbers"), Vec::<u64>::new());
        assert_eq!(extract_version_numbers(""), Vec::<u64>::new());
    }

    #[test]
    fn test_major_version() {
        assert_eq!(major_version("rustc 1.84.0-nightly"), Some(1));
        assert_eq!(major_version("v22.3.1"), Some(22));
        assert_eq!(major_version("no numbers"), None);
    }

    #[test]
    fn test_major_minor_version() {
        assert_eq!(major_minor_version("rustc 1.84.0-nightly"), Some((1, 84)));
        assert_eq!(major_minor_version("v22.3.1"), Some((22, 3)));
        assert_eq!(major_minor_version("1"), None);
        assert_eq!(major_minor_version("no numbers"), None);
    }

    #[test]
    fn test_rust_version_mismatch() {
        assert!(!rust_version_mismatch("1.84.0", "1.84.1")); // Same major.minor
        assert!(rust_version_mismatch("1.84.0", "1.85.0")); // Different minor
        assert!(rust_version_mismatch("1.84.0", "2.0.0")); // Different major
        assert!(!rust_version_mismatch("", "")); // No valid versions
    }

    #[test]
    fn test_major_version_mismatch() {
        assert!(!major_version_mismatch("1.84.0", "1.85.0")); // Same major
        assert!(major_version_mismatch("1.84.0", "2.0.0")); // Different major
        assert!(!major_version_mismatch("", "")); // No valid versions
    }

    // ========================================================================
    // Runtime label tests
    // ========================================================================

    #[test]
    fn test_runtime_label() {
        assert_eq!(runtime_label(&RequiredRuntime::Rust), "rust");
        assert_eq!(runtime_label(&RequiredRuntime::Bun), "bun");
        assert_eq!(runtime_label(&RequiredRuntime::Node), "node");
        assert_eq!(runtime_label(&RequiredRuntime::None), "none");
    }

    // ========================================================================
    // SSH helper tests
    // ========================================================================

    #[test]
    fn test_ssh_key_path_from_identity() {
        let path = ssh_key_path_from_identity(Some("~/.ssh/my_key"));
        assert!(path.to_string_lossy().contains(".ssh/my_key"));

        let default_path = ssh_key_path_from_identity(None);
        assert!(default_path.to_string_lossy().contains(".ssh/id_rsa"));
    }

    #[test]
    fn test_classify_ssh_error_message_permission_denied() {
        let err = classify_ssh_error_message(
            "host.example.com",
            "testuser",
            PathBuf::from("/home/user/.ssh/id_rsa"),
            "Permission denied (publickey)",
            Duration::from_secs(30),
        );
        assert!(matches!(err, SshError::PermissionDenied { .. }));
    }

    #[test]
    fn test_classify_ssh_error_message_connection_refused() {
        let err = classify_ssh_error_message(
            "host.example.com",
            "testuser",
            PathBuf::from("/home/user/.ssh/id_rsa"),
            "Connection refused",
            Duration::from_secs(30),
        );
        assert!(matches!(err, SshError::ConnectionRefused { .. }));
    }

    #[test]
    fn test_classify_ssh_error_message_timeout() {
        let err = classify_ssh_error_message(
            "host.example.com",
            "testuser",
            PathBuf::from("/home/user/.ssh/id_rsa"),
            "Connection timed out",
            Duration::from_secs(30),
        );
        assert!(matches!(err, SshError::ConnectionTimeout { .. }));
    }

    #[test]
    fn test_classify_ssh_error_message_host_key() {
        let err = classify_ssh_error_message(
            "host.example.com",
            "testuser",
            PathBuf::from("/home/user/.ssh/id_rsa"),
            "Host key verification failed",
            Duration::from_secs(30),
        );
        assert!(matches!(err, SshError::HostKeyVerificationFailed { .. }));
    }

    #[test]
    fn test_classify_ssh_error_message_fallback() {
        let err = classify_ssh_error_message(
            "host.example.com",
            "testuser",
            PathBuf::from("/home/user/.ssh/id_rsa"),
            "Some unknown error",
            Duration::from_secs(30),
        );
        assert!(matches!(err, SshError::ConnectionFailed { .. }));
    }

    #[test]
    fn test_ssh_error_code_mapping() {
        use rch_common::ErrorCode;
        let host = "h".to_string();
        let user = "u".to_string();
        let key = PathBuf::from("/k");

        assert_eq!(
            ssh_error_code(&SshError::PermissionDenied {
                host: host.clone(),
                user: user.clone(),
                key_path: key.clone(),
            }),
            ErrorCode::SshAuthFailed
        );
        assert_eq!(
            ssh_error_code(&SshError::ConnectionRefused {
                host: host.clone(),
                user: user.clone(),
                key_path: key.clone(),
            }),
            ErrorCode::NetworkConnectionRefused
        );
        assert_eq!(
            ssh_error_code(&SshError::ConnectionTimeout {
                host: host.clone(),
                user: user.clone(),
                key_path: key.clone(),
                timeout_secs: 30,
            }),
            ErrorCode::NetworkTimeout
        );
        assert_eq!(
            ssh_error_code(&SshError::HostKeyVerificationFailed {
                host: host.clone(),
                user: user.clone(),
                key_path: key.clone(),
            }),
            ErrorCode::SshHostKeyError
        );
        assert_eq!(
            ssh_error_code(&SshError::KeyNotFound {
                key_path: key.clone(),
            }),
            ErrorCode::SshKeyError
        );
        assert_eq!(
            ssh_error_code(&SshError::KeyInsecurePermissions {
                key_path: key.clone(),
            }),
            ErrorCode::SshKeyError
        );
        assert_eq!(
            ssh_error_code(&SshError::ConnectionFailed {
                host,
                user,
                key_path: key,
                message: "generic".into(),
            }),
            ErrorCode::SshConnectionFailed
        );
    }

    // ========================================================================
    // Text formatting tests
    // ========================================================================

    #[test]
    fn test_indent_lines() {
        assert_eq!(indent_lines("hello\nworld", "  "), "  hello\n  world");
        assert_eq!(indent_lines("single", ">> "), ">> single");
        assert_eq!(indent_lines("", "  "), "");
    }

    #[test]
    fn test_humanize_duration() {
        assert_eq!(humanize_duration(0), "0s");
        assert_eq!(humanize_duration(45), "45s");
        assert_eq!(humanize_duration(65), "1m 5s");
        assert_eq!(humanize_duration(3661), "1h 1m");
        assert_eq!(humanize_duration(90000), "1d 1h");
    }

    #[test]
    fn test_urlencoding_encode() {
        assert_eq!(urlencoding_encode("hello"), "hello");
        assert_eq!(urlencoding_encode("hello world"), "hello%20world");
        assert_eq!(urlencoding_encode("a/b?c=d"), "a%2Fb%3Fc%3Dd");
    }

    #[test]
    fn configured_socket_path_uses_active_config() -> Result<()> {
        let _guard = rch_common::test_guard!();
        struct ResetConfigOverride;
        impl Drop for ResetConfigOverride {
            fn drop(&mut self) {
                crate::config::set_test_config_override(None);
            }
        }

        let mut config = rch_common::RchConfig::default();
        config.general.socket_path = "/tmp/rch-custom-test.sock".to_string();
        crate::config::set_test_config_override(Some(config));
        let _reset = ResetConfigOverride;

        let socket_path = configured_socket_path().context("configured socket path")?;

        assert_eq!(socket_path, "/tmp/rch-custom-test.sock");
        Ok(())
    }

    #[test]
    fn toml_u32_field_accepts_valid_unsigned_range() -> Result<()> {
        let entry: toml::Value =
            toml::from_str("total_slots = 12\npriority = 42\n").context("parse worker toml")?;

        assert_eq!(toml_u32_field_or(&entry, "total_slots", 8), 12);
        assert_eq!(toml_u32_field_or(&entry, "priority", 100), 42);
        Ok(())
    }

    #[test]
    fn toml_u32_field_rejects_negative_and_overflow_values() -> Result<()> {
        let entry: toml::Value = toml::from_str("total_slots = -1\npriority = 4294967296\n")
            .context("parse worker toml")?;

        assert_eq!(toml_u32_field_or(&entry, "total_slots", 8), 8);
        assert_eq!(toml_u32_field_or(&entry, "priority", 100), 100);
        Ok(())
    }

    fn load_worker_fixture(contents: &str) -> Result<Vec<WorkerConfig>> {
        let directory = tempfile::tempdir()?;
        std::fs::write(directory.path().join("workers.toml"), contents)?;
        let _config = TestConfigDirGuard::new(directory.path().to_owned());
        load_workers_from_config()
    }

    #[test]
    fn load_workers_preserves_named_tools_and_os_fence() {
        let workers = load_worker_fixture(
            r#"
[[workers]]
id = "builder"
host = "builder.example"
os = "darwin"
tags = ["fast", "os:darwin"]
tools = [{ name = "clang", command = ["/opt/tool's bin/clang", "--version", 'a\b'] }]

[[workers]]
id = "parked"
host = "parked.example"
enabled = false
tools = [{ name = "ld.lld", command = ["ld.lld", "--version"] }]
"#,
        )
        .unwrap();
        assert_eq!(workers.len(), 1);
        assert_eq!(workers[0].id.as_str(), "builder");
        assert_eq!(workers[0].tags, ["fast", "os:darwin"]);
        assert_eq!(
            workers[0].tools,
            vec![rch_common::types::WorkerToolProbe {
                name: "clang".into(),
                command: vec![
                    "/opt/tool's bin/clang".into(),
                    "--version".into(),
                    r"a\b".into()
                ],
            }]
        );
    }

    #[test]
    fn load_workers_preserves_default_and_explicitly_empty_tools() {
        for declaration in ["", "tools = []\n"] {
            let workers = load_worker_fixture(&format!(
                "[[workers]]\nid = \"ordinary\"\nhost = \"builder.example\"\n{declaration}"
            ))
            .unwrap();
            assert_eq!(workers.len(), 1);
            assert!(workers[0].tools.is_empty());
            assert!(rch_common::declared_os(&workers[0].tags).is_none());
        }
    }

    #[test]
    fn load_workers_refuses_malformed_or_unusable_tool_probes() {
        for declaration in [
            "'clang'",
            "[{ name = 'clang' }]",
            "[{ name = 'clang', command = ['clang', 1] }]",
            "[{ name = 'bad name', command = ['clang'] }]",
            "[{ name = 'clang', command = [] }]",
        ] {
            let error = load_worker_fixture(&format!(
                "[[workers]]\nid = \"builder\"\nhost = \"builder.example\"\ntools = {declaration}\n"
            ))
            .unwrap_err();
            assert!(error.to_string().contains("builder"), "{error:#}");
            assert!(error.to_string().contains("tool probe"), "{error:#}");
        }
    }
}

// ============================================================================
// Config directory helpers
// ============================================================================

/// Get the RCH configuration directory.
///
/// Uses XDG-compliant paths via the directories crate.
pub fn config_dir() -> Option<PathBuf> {
    #[cfg(test)]
    if let Some(dir) = test_config_dir_override() {
        return Some(dir);
    }
    crate::config::config_dir()
}

#[cfg(test)]
thread_local! {
    static TEST_CONFIG_DIR_OVERRIDE: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn test_config_dir_override() -> Option<PathBuf> {
    TEST_CONFIG_DIR_OVERRIDE.with(|override_path| override_path.borrow().clone())
}

#[cfg(test)]
pub(crate) fn set_test_config_dir_override(path: Option<PathBuf>) {
    TEST_CONFIG_DIR_OVERRIDE.with(|override_path| *override_path.borrow_mut() = path);
}

#[cfg(test)]
pub(crate) struct TestConfigDirGuard(Option<PathBuf>);

#[cfg(test)]
impl TestConfigDirGuard {
    pub(crate) fn new(path: PathBuf) -> Self {
        Self(TEST_CONFIG_DIR_OVERRIDE.with(|slot| slot.replace(Some(path))))
    }
}

#[cfg(test)]
impl Drop for TestConfigDirGuard {
    fn drop(&mut self) {
        set_test_config_dir_override(self.0.take());
    }
}

// ============================================================================
// Workers configuration helpers
// ============================================================================

/// Validate the entire selection before discovering toolchains, locating
/// binaries or contacting a worker. Never broaden a single ID into --all.
pub(super) fn setup_targets(worker_id: Option<&str>, all: bool) -> Result<Vec<WorkerConfig>> {
    use rch_common::{ApiError, ErrorCode};

    if worker_id.is_some() == all {
        return Err(ApiError::new(
            ErrorCode::ConfigValidationError,
            "Specify a worker ID or --all, but not both",
        )
        .into());
    }
    let mut workers = load_setup_workers()?;
    if workers.is_empty() {
        return Err(ApiError::new(
            ErrorCode::ConfigNotFound,
            "No enabled workers configured. Run 'rch workers discover --add' first.",
        )
        .into());
    }
    if let Some(id) = worker_id {
        workers.retain(|worker| worker.id.as_str() == id);
        if workers.len() != 1 {
            return Err(ApiError::new(
                ErrorCode::ConfigInvalidWorker,
                format!(
                    "Expected one enabled worker named '{id}', found {}",
                    workers.len()
                ),
            )
            .into());
        }
    }
    Ok(workers)
}

/// Validate SSH destinations before building any plan. The fleet executor
/// indexes its connections by worker ID, so a duplicate would silently route
/// both entries to the last host. Only enabled entries participate.
pub(crate) fn load_setup_workers() -> Result<Vec<WorkerConfig>> {
    let workers = read_workers(WorkerSelection::Setup)?;
    let mut ids = std::collections::HashSet::new();
    for worker in &workers {
        let id = worker.id.as_str();
        if !ids.insert(id) {
            return Err(rch_common::ApiError::new(
                rch_common::ErrorCode::ConfigInvalidWorker,
                format!("More than one enabled worker has ID {id:?}"),
            )
            .into());
        }
    }
    Ok(workers)
}

/// Load workers from configuration file.
///
/// Returns an empty vector if no workers are configured. Does not print
/// any messages - callers should handle the empty case appropriately.
pub fn load_workers_from_config() -> Result<Vec<WorkerConfig>> {
    read_workers(WorkerSelection::Enabled)
}

/// Only a single, explicitly named policy inspection may include an entry
/// with enabled=false. Keep fleet reads and setup strictly enabled-only.
#[cfg(unix)]
pub(super) fn load_policy_worker(id: &str) -> Result<WorkerConfig> {
    let mut selected = read_workers(WorkerSelection::Policy(id.to_owned()))?.into_iter();
    let worker = selected.next().ok_or_else(|| {
        rch_common::ApiError::new(
            rch_common::ErrorCode::ConfigInvalidWorker,
            format!("Worker {id:?} not found in workers.toml"),
        )
    })?;
    if selected.next().is_some() {
        return Err(rch_common::ApiError::new(
            rch_common::ErrorCode::ConfigInvalidWorker,
            format!("More than one worker has ID {id:?}, including disabled entries"),
        )
        .into());
    }
    Ok(worker)
}

enum WorkerSelection {
    Enabled,
    Setup,
    #[cfg(unix)]
    Policy(String),
}

fn read_workers(selection: WorkerSelection) -> Result<Vec<WorkerConfig>> {
    let config_path = config_dir()
        .map(|d| d.join("workers.toml"))
        .context("Could not determine config directory")?;

    if !config_path.exists() {
        return Ok(vec![]);
    }

    let contents = std::fs::read_to_string(&config_path)
        .with_context(|| format!("Failed to read {:?}", config_path))?;

    // Parse the TOML - expect [[workers]] array
    let parsed: toml::Value =
        toml::from_str(&contents).with_context(|| format!("Failed to parse {:?}", config_path))?;

    let empty_array = vec![];
    let workers_array = parsed
        .get("workers")
        .and_then(|w| w.as_array())
        .unwrap_or(&empty_array);

    let mut workers = Vec::new();
    for entry in workers_array {
        let enabled = entry.get("enabled").and_then(toml::Value::as_bool) != Some(false);
        let purpose = match &selection {
            #[cfg(unix)]
            WorkerSelection::Policy(id) => {
                if entry.get("id").and_then(toml::Value::as_str) != Some(id.as_str()) {
                    continue;
                }
                Some("policy inspection")
            }
            _ if !enabled => continue,
            WorkerSelection::Enabled => None,
            WorkerSelection::Setup => Some("setup"),
        };
        // A display fallback such as "localhost" must never select a machine
        // for deployment or inspection. Validate the entries we will act on.
        if let Some(purpose) = purpose {
            entry
                .clone()
                .try_into::<crate::config::WorkerEntry>()
                .map_err(|error| {
                    rch_common::ApiError::new(
                        rch_common::ErrorCode::ConfigInvalidWorker,
                        format!(
                            "Invalid {purpose} target in {}: {error}",
                            config_path.display()
                        ),
                    )
                })?;
        }

        let id = entry
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let host = entry
            .get("host")
            .and_then(|v| v.as_str())
            .unwrap_or("localhost");
        let user = entry
            .get("user")
            .and_then(|v| v.as_str())
            .unwrap_or("ubuntu");
        if let Some(purpose) = purpose
            && ([id, host, user].iter().any(|field| field.trim().is_empty())
                || is_example_worker(id, host))
        {
            return Err(rch_common::ApiError::new(
                rch_common::ErrorCode::ConfigInvalidWorker,
                format!(
                    "Replace the empty or example worker {id:?} in workers.toml before {purpose}"
                ),
            )
            .into());
        }
        let identity_file = entry
            .get("identity_file")
            .and_then(|v| v.as_str())
            .unwrap_or("~/.ssh/id_rsa");
        let total_slots = toml_u32_field_or(entry, "total_slots", 8);
        let priority = toml_u32_field_or(entry, "priority", 100);
        let mut tags: Vec<String> = entry
            .get("tags")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|t| t.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        // Mirrors `WorkerEntry -> WorkerConfig` in the daemon: `os = "windows"`
        // becomes the reserved `os:windows` tag.
        if let Some(os) = entry
            .get("os")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            let tag = rch_common::os_tag(os);
            if !tags.contains(&tag) {
                tags.push(tag);
            }
        }
        let growth_cap = entry
            .get("max_build_growth_gib")
            .map(|value| value.clone().try_into::<std::num::NonZeroU32>())
            .transpose()
            .with_context(|| {
                format!("Invalid max_build_growth_gib for worker {id:?} in {config_path:?}")
            })?;
        rch_common::types::set_worker_growth_cap(&mut tags, growth_cap);
        let tools = entry
            .get("tools")
            .map(|value| {
                value
                    .clone()
                    .try_into::<Vec<rch_common::types::WorkerToolProbe>>()
            })
            .transpose()
            .with_context(|| format!("Invalid tool probes for worker {id:?} in {config_path:?}"))?
            .unwrap_or_default();
        for tool in &tools {
            rch_common::capability_probe::NamedToolProbe::try_from(tool).with_context(|| {
                format!("Worker {id:?} in {config_path:?} declares an unusable tool probe")
            })?;
        }

        let remote_base = entry
            .get("remote_base")
            .map(|base| {
                let base = base
                    .as_str()
                    .with_context(|| format!("remote_base for worker {id:?} must be a string"))?;
                rch_common::types::validate_worker_remote_base(
                    base,
                    rch_common::declared_os(&tags).as_deref(),
                )
                .map_err(anyhow::Error::msg)
                .with_context(|| {
                    format!("Invalid remote_base for worker {id:?} in {config_path:?}")
                })
            })
            .transpose()?;

        workers.push(WorkerConfig {
            id: WorkerId::new(id),
            host: host.to_string(),
            user: user.to_string(),
            identity_file: identity_file.to_string(),
            total_slots,
            priority,
            tags,
            tools,
            remote_base,
        });
    }

    Ok(workers)
}

pub(super) fn is_example_worker(id: &str, host: &str) -> bool {
    id == "worker1" && matches!(host, "192.168.1.100" | "192.0.2.10")
}

fn toml_u32_field_or(entry: &toml::Value, key: &str, default: u32) -> u32 {
    entry
        .get(key)
        .and_then(|value| value.as_integer())
        .and_then(|value| u32::try_from(value).ok())
        .unwrap_or(default)
}

// ============================================================================
// Daemon communication helpers
// ============================================================================

/// Helper to send command to daemon socket.
#[cfg(not(unix))]
pub async fn send_daemon_command(_command: &str) -> Result<String> {
    Err(PlatformError::UnixOnly {
        feature: "daemon commands".to_string(),
    })?
}

/// Helper to send command to daemon socket.
#[cfg(unix)]
pub async fn send_daemon_command(command: &str) -> Result<String> {
    let socket_path_str = configured_socket_path()?;
    let socket_path = Path::new(&socket_path_str);
    // Use the actual connect error. An existence check can race a restart and
    // also reports a missing socket when the directory is inaccessible.
    send_daemon_command_to_socket(socket_path, command)
        .await
        .map_err(|error| {
            use std::io::ErrorKind;
            let storage = super::daemon::SocketStorageFull::inspect(socket_path);
            let kind = error.downcast_ref::<std::io::Error>().map(|e| e.kind());
            match kind {
                Some(ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
                    let exists = kind == Some(ErrorKind::ConnectionRefused);
                    let api = super::daemon::daemon_not_running_error(
                        &socket_path_str,
                        exists,
                        storage.as_ref(),
                    );
                    // Keep the underlying transport and daemon errors available to recovery.
                    if exists {
                        error.context(api)
                    } else {
                        error
                            .context(DaemonError::SocketNotFound {
                                socket_path: socket_path_str.clone(),
                            })
                            .context(api)
                    }
                }
                _ => match storage {
                    Some(full) => full.connection_error(error),
                    None => error,
                },
            }
        })
}

#[cfg(unix)]
pub(crate) async fn send_daemon_command_to_socket(
    socket_path: &Path,
    command: &str,
) -> Result<String> {
    send_daemon_command_to_socket_with_cancellation_deadline(socket_path, command, None).await
}

/// A same-identity cancellation may use its remaining operation budget for
/// the acknowledgement, including when the client pins a recorded endpoint.
#[cfg(unix)]
pub(super) async fn send_daemon_command_to_socket_with_cancellation_deadline(
    socket_path: &Path,
    command: &str,
    cancellation_deadline: Option<tokio::time::Instant>,
) -> Result<String> {
    let stream = tokio::time::timeout(
        DAEMON_COMMAND_CONNECT_TIMEOUT,
        UnixStream::connect(socket_path),
    )
    .await
    .context("Timed out connecting to daemon socket")??;
    let (reader, mut writer) = stream.into_split();

    tokio::time::timeout(DAEMON_COMMAND_IO_TIMEOUT, async {
        writer.write_all(command.as_bytes()).await?;
        writer.flush().await?;
        writer.shutdown().await
    })
    .await
    .context("Timed out sending daemon command")??;

    let mut reader = BufReader::new(reader);
    let mut response = String::new();
    let response_deadline = daemon_command_response_deadline(
        command,
        tokio::time::Instant::now(),
        cancellation_deadline,
    );
    tokio::time::timeout_at(response_deadline, reader.read_to_string(&mut response))
        .await
        .context("Timed out waiting for daemon response")??;

    Ok(response)
}

#[cfg(unix)]
fn daemon_command_response_deadline(
    command: &str,
    now: tokio::time::Instant,
    cancellation_deadline: Option<tokio::time::Instant>,
) -> tokio::time::Instant {
    if daemon_command_is_cancellation(command)
        && let Some(deadline) = cancellation_deadline
    {
        return deadline;
    }
    // Identity/status requests and all other commands retain their existing
    // per-request limits, even if a caller supplies a cancellation deadline.
    now + daemon_command_response_timeout(command)
}

#[cfg(unix)]
fn daemon_command_response_timeout(command: &str) -> Duration {
    daemon_command_response_timeout_with_scale(command, rch_common::timing::configured())
}

#[cfg(unix)]
fn daemon_command_response_timeout_with_scale(
    command: &str,
    scale: rch_common::timing::TimingScale,
) -> Duration {
    if daemon_command_is_capabilities_refresh(command) {
        DAEMON_CAPABILITIES_REFRESH_RESPONSE_TIMEOUT
    } else if daemon_command_is_cancellation(command) {
        // The daemon scales its complete cleanup window. Both admitted builds
        // and queued wrappers can enter that same remote cancellation path.
        scale.duration(DAEMON_CANCELLATION_RESPONSE_TIMEOUT)
    } else if command.starts_with("POST /restart-admission") {
        // A daemon on a host at load ~130 took over 10 s to answer; the
        // barrier is an operator action, so wait for its verdict.
        DAEMON_RESTART_ADMISSION_RESPONSE_TIMEOUT
    } else if let Some(budget) = daemon_command_self_test_budget(command) {
        // A queued probe or canary build can outlast the ordinary IO limit.
        let secs = budget
            .saturating_add(DAEMON_SELF_TEST_RESPONSE_MARGIN_SECS)
            .min(DAEMON_SELF_TEST_RESPONSE_TIMEOUT_CAP.as_secs());
        Duration::from_secs(secs).max(DAEMON_COMMAND_IO_TIMEOUT)
    } else {
        DAEMON_COMMAND_IO_TIMEOUT
    }
}

#[cfg(unix)]
fn daemon_command_is_cancellation(command: &str) -> bool {
    let mut words = command.lines().next().unwrap_or("").split_whitespace();
    if words.next() != Some("POST") {
        return false;
    }
    let target = words.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("");
    if path == "/builds/cancel-all" {
        // The daemon owns a bounded batch after caller disconnect. This
        // allowance covers one full cancellation window; larger batches can
        // outlive it and remain inspectable through active history/events.
        return true;
    }
    // A forget may ask the worker once, within the same cleanup window.
    let build = path
        .strip_prefix("/builds/")
        .and_then(|rest| {
            rest.strip_suffix("/cancel")
                .or_else(|| rest.strip_suffix("/forget"))
        })
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit()));
    // Unlike the build endpoints, the daemon's queued-job route accepts only
    // the bare path. A query suffix must not receive a cancellation allowance.
    let job = target
        .strip_prefix("/jobs/")
        .and_then(|rest| rest.strip_suffix("/cancel"))
        .and_then(|wrapper| wrapper.strip_prefix(rch_common::job_identity::LOCAL_WRAPPER_ID_PREFIX))
        .is_some_and(|uuid| uuid::Uuid::parse_str(uuid).is_ok());
    build || job
}

/// The jobs command first verifies admitted identity through a status request,
/// then waits for the cancellation receipt. Its outer deadline must cover both
/// complete IPC requests, including connect/write time, rather than truncate
/// the daemon's cleanup window. A queued job needs only the second request.
#[cfg(unix)]
pub(super) fn daemon_job_cancellation_timeout(scale: rch_common::timing::TimingScale) -> Duration {
    DAEMON_COMMAND_CONNECT_TIMEOUT * 2
        + DAEMON_COMMAND_IO_TIMEOUT * 3
        + scale.duration(DAEMON_CANCELLATION_RESPONSE_TIMEOUT)
}

/// Budget in seconds for the blocking self-test routes only.
#[cfg(unix)]
fn daemon_command_self_test_budget(command: &str) -> Option<u64> {
    let mut request = command.lines().next()?.split_whitespace();
    if request.next()? != "POST" {
        return None;
    }
    let target = request.next()?;
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    match path {
        "/self-test/load-canary" => {
            // The daemon can wait for admission, then spend another full
            // timeout executing the probe before returning its receipt.
            Some(rch_common::storm_control::load_probe_query_timeout_secs(query) * 2)
        }
        "/self-test/run" => Some(
            query
                .split('&')
                .rev()
                .find_map(|param| param.strip_prefix("timeout="))
                .and_then(|value| value.parse().ok())
                .unwrap_or(DAEMON_SELF_TEST_DEFAULT_TIMEOUT_SECS),
        ),
        _ => None,
    }
}

#[cfg(unix)]
fn daemon_command_is_capabilities_refresh(command: &str) -> bool {
    let request_target = command
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("");
    let Some(query) = request_target.strip_prefix("/workers/capabilities?") else {
        return false;
    };

    query.split('&').any(|param| {
        let mut kv = param.splitn(2, '=');
        let key = kv.next().unwrap_or("");
        let value = kv.next().unwrap_or("");
        key == "refresh" && (value == "1" || value.eq_ignore_ascii_case("true"))
    })
}

#[cfg(all(test, unix))]
mod daemon_command_tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt};
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn send_daemon_command_half_closes_request_before_waiting_for_response() -> Result<()> {
        let temp_dir = rch_common::testing::short_socket_dir();
        let socket_path = temp_dir.path().join("rch-test.sock");
        let listener = UnixListener::bind(&socket_path).context("bind test socket")?;

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.context("accept client")?;
            let (reader, mut writer) = stream.into_split();
            let mut reader = BufReader::new(reader);

            let mut line = String::new();
            reader.read_line(&mut line).await.context("read request")?;
            assert_eq!(line, "GET /status\n");

            let mut eof_probe = String::new();
            let bytes = tokio::time::timeout(
                Duration::from_secs(1),
                reader.read_to_string(&mut eof_probe),
            )
            .await
            .context("client should half-close request")?
            .context("read client eof")?;
            assert_eq!(bytes, 0);

            writer
                .write_all(b"HTTP/1.1 200 OK\r\n\r\n{\"ok\":true}\n")
                .await
                .context("write response")?;
            Result::<()>::Ok(())
        });

        let response = send_daemon_command_to_socket(&socket_path, "GET /status\n")
            .await
            .context("daemon response")?;
        assert!(response.contains("\"ok\":true"));
        server.await.context("server task")??;
        Ok(())
    }

    #[test]
    fn capabilities_refresh_command_gets_extended_response_timeout() {
        assert_eq!(
            daemon_command_response_timeout("GET /workers/capabilities?refresh=true\n"),
            DAEMON_CAPABILITIES_REFRESH_RESPONSE_TIMEOUT
        );
        assert_eq!(
            daemon_command_response_timeout("GET /workers/capabilities?worker=all&refresh=1\n"),
            DAEMON_CAPABILITIES_REFRESH_RESPONSE_TIMEOUT
        );
    }

    #[test]
    fn ordinary_daemon_commands_keep_default_response_timeout() {
        assert_eq!(
            daemon_command_response_timeout("GET /workers/capabilities\n"),
            DAEMON_COMMAND_IO_TIMEOUT
        );
        assert_eq!(
            daemon_command_response_timeout("GET /workers/capabilities?refresh=false\n"),
            DAEMON_COMMAND_IO_TIMEOUT
        );
        assert_eq!(
            daemon_command_response_timeout("GET /status\n"),
            DAEMON_COMMAND_IO_TIMEOUT
        );
    }

    #[test]
    fn busy_worker_cancellation_waits_for_the_daemon_cleanup_budget() {
        for command in [
            "POST /builds/42/cancel\n",
            "POST /builds/42/cancel?force=true&local_wrapper_id=owner\n",
            "POST /builds/cancel-all?force=false\n",
            "POST /jobs/rchw-12345678-1234-4321-8765-123456789abc/cancel\n",
        ] {
            assert_eq!(
                daemon_command_response_timeout_with_scale(command, Default::default()),
                DAEMON_CANCELLATION_RESPONSE_TIMEOUT,
                "{command}"
            );
        }
        for command in [
            "GET /builds/42/cancel\n",
            "POST /builds/42/cancel-extra\n",
            "POST /builds/not-an-id/cancel\n",
            "POST /builds//cancel\n",
            "POST /builds/cancel-all-extra\n",
            "GET /jobs/rchw-12345678-1234-4321-8765-123456789abc/cancel\n",
            "POST /jobs/rchw-12345678-1234-4321-8765-123456789abc/cancel-extra\n",
            "POST /jobs/rchw-12345678-1234-4321-8765-123456789abc/cancel?force=true\n",
            "POST /jobs/rchw-12345678-1234-4321-8765-123456789abc/cancel?\n",
            "POST /jobs/rchw-invalid/cancel\n",
            "POST /jobs/42/cancel\n",
            "POST /jobs//cancel\n",
            "GET /status\n",
        ] {
            assert_eq!(
                daemon_command_response_timeout_with_scale(command, Default::default()),
                DAEMON_COMMAND_IO_TIMEOUT,
                "{command}"
            );
        }
    }

    #[test]
    fn cancellation_deadlines_cover_scaled_cleanup_and_identity_lookup() {
        for multiplier in [1.0, 1.5, 10.0] {
            let scale = rch_common::timing::TimingScale::try_from(multiplier).unwrap();
            // The daemon uses this scaled 60s outer cleanup window. The
            // response allowance must still leave time to return its receipt.
            let cleanup = scale.duration(Duration::from_secs(60));
            for command in [
                "POST /builds/42/cancel\n",
                "POST /builds/cancel-all\n",
                "POST /jobs/rchw-12345678-1234-4321-8765-123456789abc/cancel\n",
            ] {
                let response = daemon_command_response_timeout_with_scale(command, scale);
                assert!(response > cleanup, "{command}, scale={multiplier}");
                assert!(response <= rch_common::timing::MAX_CONTROL_TIMEOUT);
                let status_request = DAEMON_COMMAND_CONNECT_TIMEOUT + DAEMON_COMMAND_IO_TIMEOUT * 2;
                let cancel_request =
                    DAEMON_COMMAND_CONNECT_TIMEOUT + DAEMON_COMMAND_IO_TIMEOUT + response;
                assert!(
                    daemon_job_cancellation_timeout(scale) >= status_request + cancel_request,
                    "the jobs deadline must permit both complete IPC requests"
                );
            }
            assert_eq!(
                daemon_command_response_timeout_with_scale("GET /status\n", scale),
                DAEMON_COMMAND_IO_TIMEOUT,
                "ordinary polling must remain promptly bounded"
            );
        }
    }

    #[test]
    fn cancellation_response_read_uses_the_remaining_explicit_job_deadline() {
        let started = tokio::time::Instant::now();
        let requested = started + Duration::from_secs(900);
        let response_started = started + Duration::from_secs(125);
        for command in [
            "POST /builds/42/cancel?local_wrapper_id=rchw-12345678-1234-4321-8765-123456789abc\n",
            "POST /jobs/rchw-12345678-1234-4321-8765-123456789abc/cancel\n",
        ] {
            assert_eq!(
                daemon_command_response_deadline(command, response_started, Some(requested)),
                requested,
                "the actual response read must use the remaining job budget, not a fresh 75s or 900s window"
            );
            assert_eq!(
                daemon_command_response_deadline(
                    command,
                    requested + Duration::from_secs(1),
                    Some(requested)
                ),
                requested,
                "an expired operation budget must stay expired"
            );
        }
        for command in [
            "GET /status\n",
            "GET /builds/42?local_wrapper_id=rchw-12345678-1234-4321-8765-123456789abc\n",
            "POST /jobs/rchw-12345678-1234-4321-8765-123456789abc/cancel?force=true\n",
        ] {
            assert_eq!(
                daemon_command_response_deadline(command, response_started, Some(requested)),
                response_started + DAEMON_COMMAND_IO_TIMEOUT,
                "identity queries and unrecognized cancellation routes keep the ordinary response limit"
            );
        }
    }

    #[test]
    fn self_test_run_command_waits_for_worker_budget_plus_margin() {
        // A self-test canary blocks the daemon for the whole build; the client
        // must wait the requested per-worker budget plus the fixed margin.
        assert_eq!(
            daemon_command_response_timeout("POST /self-test/run?worker=css&timeout=180\n"),
            Duration::from_secs(180 + DAEMON_SELF_TEST_RESPONSE_MARGIN_SECS)
        );
        // Param order / extra params must not matter.
        assert_eq!(
            daemon_command_response_timeout(
                "POST /self-test/run?debug=true&timeout=120&worker=hz1\n"
            ),
            Duration::from_secs(120 + DAEMON_SELF_TEST_RESPONSE_MARGIN_SECS)
        );
    }

    #[test]
    fn self_test_run_without_timeout_uses_default_budget() {
        assert_eq!(
            daemon_command_response_timeout("POST /self-test/run\n"),
            Duration::from_secs(
                DAEMON_SELF_TEST_DEFAULT_TIMEOUT_SECS + DAEMON_SELF_TEST_RESPONSE_MARGIN_SECS
            )
        );
        assert_eq!(
            daemon_command_response_timeout("POST /self-test/run?all=true\n"),
            Duration::from_secs(
                DAEMON_SELF_TEST_DEFAULT_TIMEOUT_SECS + DAEMON_SELF_TEST_RESPONSE_MARGIN_SECS
            )
        );
    }

    #[test]
    fn self_test_run_response_timeout_is_capped() {
        // A pathological huge timeout cannot wedge the client past the cap.
        assert_eq!(
            daemon_command_response_timeout("POST /self-test/run?timeout=999999999\n"),
            DAEMON_SELF_TEST_RESPONSE_TIMEOUT_CAP
        );
    }

    #[test]
    fn load_canary_allows_queue_and_execution_before_the_release_margin() {
        for (query, phase_secs) in [
            ("", 60),
            ("&timeout=bad", 60),
            ("&timeout=0", 1),
            ("&timeout=30&slots=1&worker=w1", 30),
            ("&timeout=45&timeout=90&timeout=bad", 90),
            ("&timeout=18446744073709551615", 600),
        ] {
            let request = format!("POST /self-test/load-canary?submission_id=rchw-1{query}\n");
            let now = tokio::time::Instant::now();
            assert_eq!(
                daemon_command_response_deadline(&request, now, Some(now)),
                now + Duration::from_secs(phase_secs * 2 + DAEMON_SELF_TEST_RESPONSE_MARGIN_SECS),
                "{request}"
            );
        }
    }

    #[test]
    fn self_test_status_and_lookalike_routes_keep_default_timeout() {
        for request in [
            "GET /self-test/status\n",
            "GET /self-test/run?timeout=60\n",
            "POST /self-test/run-extra?worker=css\n",
            "GET /self-test/load-canary?timeout=60\n",
            "POST /self-test/load-canary-extra?timeout=60\n",
            "POST /self-test/load-canary/history\n",
        ] {
            assert_eq!(
                daemon_command_response_timeout(request),
                DAEMON_COMMAND_IO_TIMEOUT,
                "{request}"
            );
        }
    }
}
