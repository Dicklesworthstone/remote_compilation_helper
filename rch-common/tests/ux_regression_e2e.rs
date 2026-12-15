//! UX Regression & Redaction Contract E2E Tests (bd-8map6 / bd-1qhj)
//!
//! Exercises REAL `rch_common` human-facing diagnostics, error-catalog remediation,
//! command/secret/path redaction, and `ErrorPanel` serialization across contexts
//! (replacing the retired local `SimWorker` / `UxScenario` theater suite in-place):
//! - `rch_common::errors::catalog::{ErrorCode, ErrorCategory}`
//! - `rch_common::redaction::{redact_secrets, redact_path, REDACTION_SENTINEL}`
//! - `rch_common::util::mask_sensitive_command`
//! - `rch_common::ui::{OutputContext, error::{ErrorPanel, ErrorSeverity}}`

use rch_common::errors::catalog::{ErrorCategory, ErrorCode};
use rch_common::redaction::{REDACTION_SENTINEL, redact_path, redact_secrets};
use rch_common::ui::OutputContext;
use rch_common::ui::error::{ErrorPanel, ErrorSeverity};
use rch_common::util::mask_sensitive_command;

#[test]
fn error_catalog_entries_have_canonical_codes_messages_and_remediation() {
    let representative_codes = [
        (ErrorCode::ConfigNotFound, ErrorCategory::Config),
        (ErrorCode::ConfigNoWorkers, ErrorCategory::Config),
        (ErrorCode::SshConnectionFailed, ErrorCategory::Network),
        (ErrorCode::SshAuthFailed, ErrorCategory::Network),
        (ErrorCode::WorkerNoneAvailable, ErrorCategory::Worker),
        (ErrorCode::WorkerAllUnhealthy, ErrorCategory::Worker),
        (ErrorCode::TransferRsyncFailed, ErrorCategory::Transfer),
        (ErrorCode::TransferDiskFull, ErrorCategory::Transfer),
        (ErrorCode::InternalDaemonNotRunning, ErrorCategory::Internal),
        (ErrorCode::InternalDaemonSocket, ErrorCategory::Internal),
    ];

    for (code, expected_category) in representative_codes {
        let entry = code.entry();
        assert!(
            entry.code.starts_with("RCH-E"),
            "ErrorCode {code:?} must format with RCH-E prefix, got {}",
            entry.code
        );
        assert_eq!(entry.category, expected_category);
        assert!(
            !entry.message.trim().is_empty(),
            "ErrorCode {} must have a non-empty message",
            entry.code
        );
        assert!(
            !entry.remediation.is_empty(),
            "ErrorCode {} must provide concrete remediation steps",
            entry.code
        );
        assert!(
            entry.remediation.iter().all(|step| !step.trim().is_empty()),
            "ErrorCode {} remediation steps must be non-empty",
            entry.code
        );
    }
}

#[test]
fn error_panel_serializes_deterministically_and_formats_display_cleanly() {
    let entry = ErrorCode::SshConnectionFailed.entry();
    let panel = ErrorPanel::error(&entry.code, "SSH Connection Failed")
        .message(&entry.message)
        .context("Worker", "w-edge-1")
        .suggestions(entry.remediation.clone())
        .caused_by("connection refused on port 22", Some("ECONNREFUSED".into()));

    let display = panel.to_string();
    assert!(display.contains(&entry.code));
    assert!(display.contains("SSH Connection Failed"));
    assert!(display.contains(&entry.message));

    let json = panel.to_json().expect("ErrorPanel JSON serialization");
    let parsed: serde_json::Value = serde_json::from_str(&json).expect("valid ErrorPanel JSON");
    assert_eq!(parsed["code"], entry.code);
    assert_eq!(parsed["title"], "SSH Connection Failed");
    assert_eq!(parsed["severity"], "error");
    assert_eq!(
        parsed["suggestions"]
            .as_array()
            .expect("suggestions array")
            .len(),
        entry.remediation.len()
    );

    // Warning and Info severities serialize cleanly too.
    let warn_panel = ErrorPanel::warning("RCH-E201", "Worker Degraded")
        .with_severity(ErrorSeverity::Warning)
        .message("Fallback active");
    let warn_json: serde_json::Value =
        serde_json::from_str(&warn_panel.to_json_compact().expect("compact json"))
            .expect("valid JSON");
    assert_eq!(warn_json["severity"], "warning");

    // Machine output context renders silently to stderr (caller emits JSON to stdout).
    warn_panel.render(OutputContext::Machine);
}

#[test]
fn secret_and_path_redaction_strips_tokens_passwords_and_home_usernames() {
    // Standalone provider-shaped tokens are replaced with REDACTION_SENTINEL.
    let bearer_secret = "ghp_1234567890abcdef1234567890abcdef1234";
    let bearer_redacted = redact_secrets(&format!("Authorization: Bearer {bearer_secret}"));
    assert!(
        !bearer_redacted.contains(bearer_secret),
        "redact_secrets leaked bearer token: `{bearer_redacted}`"
    );
    assert!(
        bearer_redacted.contains(REDACTION_SENTINEL),
        "redact_secrets should replace shaped bearer token with REDACTION_SENTINEL: `{bearer_redacted}`"
    );

    // KEY=value secrets are masked via mask_sensitive_command (`***`) before shaped patterns.
    let env_samples = [
        (
            "GITHUB_TOKEN=github_pat_11ABCDEF0123456789_xyz9876543210abcdef",
            "github_pat_11ABCDEF0123456789_xyz9876543210abcdef",
        ),
        (
            "export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        ),
    ];
    for (raw, secret) in env_samples {
        let redacted = redact_secrets(raw);
        assert!(
            !redacted.contains(secret),
            "redact_secrets leaked secret `{secret}` in output `{redacted}`"
        );
        assert!(
            redacted.contains("***") || redacted.contains(REDACTION_SENTINEL),
            "redact_secrets should visibly mask secret value: `{redacted}`"
        );
    }

    let linux_home = redact_path("/home/alice/projects/secret-repo/Cargo.toml");
    assert_eq!(
        linux_home,
        "/home/<redacted>/projects/secret-repo/Cargo.toml"
    );

    let mac_home = redact_path("/Users/bob/.ssh/id_ed25519");
    assert_eq!(mac_home, "/Users/<redacted>/.ssh/id_ed25519");
}

#[test]
fn mask_sensitive_command_redacts_inline_secrets_while_preserving_cargo_command() {
    let raw =
        "API_TOKEN=super_secret_token_999 AWS_SECRET_ACCESS_KEY=topsecret cargo test --workspace";
    let masked = mask_sensitive_command(raw);

    assert!(
        !masked.contains("super_secret_token_999"),
        "API_TOKEN value leaked in masked command: {masked}"
    );
    assert!(
        !masked.contains("topsecret"),
        "AWS_SECRET_ACCESS_KEY value leaked in masked command: {masked}"
    );
    assert!(
        masked.contains("cargo test --workspace"),
        "non-sensitive compilation command should stay legible for operators: {masked}"
    );
}
