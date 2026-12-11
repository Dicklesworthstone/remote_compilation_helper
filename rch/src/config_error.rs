//! Configuration diagnostics shared with the synchronous hook frontend.

use miette::{Diagnostic, NamedSource, SourceSpan};
use std::path::PathBuf;
use thiserror::Error;

/// Configuration failures, preserving the CLI's RCH-E001 through RCH-E012 codes.
#[allow(unused_assignments)]
#[derive(Error, Diagnostic, Debug)]
pub enum ConfigError {
    #[error("Config file not found: {path}")]
    #[diagnostic(code("RCH-E001"), help("Create a config file with: rch config init"))]
    NotFound { path: PathBuf },

    #[error("Failed to read config file: {path}")]
    #[diagnostic(
        code("RCH-E002"),
        help("Check that the file exists and you have read permissions")
    )]
    ReadFailed {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("Invalid TOML syntax in config")]
    #[diagnostic(code("RCH-E003"))]
    ParseError {
        #[source_code]
        src: NamedSource<String>,
        #[label("{message}")]
        span: SourceSpan,
        message: String,
    },

    #[error("Invalid value for '{field}': {reason}")]
    #[diagnostic(code("RCH-E004"), help("{suggestion}"))]
    InvalidValue {
        field: String,
        reason: String,
        suggestion: String,
    },

    #[error("Workers config not found: {path}")]
    #[diagnostic(
        code("RCH-E005"),
        help(
            "Create a workers config at ~/.config/rch/workers.toml\nExample:\n\n[[workers]]\nid = \"worker1\"\nhost = \"192.168.1.100\"\nuser = \"ubuntu\"\nidentity_file = \"~/.ssh/id_rsa\"\ntotal_slots = 16\n"
        )
    )]
    WorkersNotFound { path: PathBuf },

    #[error("Failed to parse workers config: {path}")]
    #[diagnostic(
        code("RCH-E006"),
        help("Check the TOML syntax in your workers.toml file")
    )]
    WorkersParseError { path: PathBuf, message: String },

    #[error("No workers configured")]
    #[diagnostic(
        code("RCH-E007"),
        help("Configure workers in ~/.config/rch/workers.toml")
    )]
    NoWorkers,

    #[error("Worker '{worker_id}' not found in configuration")]
    #[diagnostic(code("RCH-E008"), help("List available workers: rch workers list"))]
    WorkerNotFound { worker_id: String },

    #[error("Duplicate worker ID: {worker_id}")]
    #[diagnostic(
        code("RCH-E009"),
        help("Each worker must have a unique ID in workers.toml")
    )]
    DuplicateWorkerId { worker_id: String },

    #[error("Invalid worker configuration for '{worker_id}': {reason}")]
    #[diagnostic(code("RCH-E010"), help("{suggestion}"))]
    InvalidWorker {
        worker_id: String,
        reason: String,
        suggestion: String,
    },

    #[error("Missing required field: {field}")]
    #[diagnostic(code("RCH-E011"), help("Add the '{field}' field to your config file"))]
    MissingField { field: String },

    #[error("Configuration migration required: {reason}")]
    #[diagnostic(
        code("RCH-E012"),
        help("Run 'rch config validate' and update ~/.config/rch/config.toml")
    )]
    MigrationRequired { reason: String },
}

impl ConfigError {
    pub fn from_toml_error(path: &std::path::Path, content: String, err: toml::de::Error) -> Self {
        let span = err.span().map(|s| (s.start, s.end.saturating_sub(s.start)));
        Self::ParseError {
            src: NamedSource::new(path.display().to_string(), content),
            span: span.map(|(o, l)| (o, l).into()).unwrap_or((0, 0).into()),
            message: err.message().to_string(),
        }
    }
}
