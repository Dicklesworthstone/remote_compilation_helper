//! Back up the RABS metadata index on demand and check existing backups.
//!
//! The daemon makes the same backups on a schedule when `RABS_BACKUP_DIR` is
//! set. Everything here reads the index through a read-only snapshot, so it
//! works next to a running daemon.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Subcommand;
use rabs_cas::metadata_backup::{
    self, BACKUP_DATABASE, BackupError, BackupFailure, BackupLimits, BackupManifest,
};
use rch_common::{ApiError, ApiResponse, ErrorCode};
use serde::Serialize;

use crate::ui::context::OutputContext;

const STATUS_SCHEMA: &str = "rch.rabs-backup-status.v1";

/// Copies of the metadata index.
#[derive(Debug, Subcommand)]
pub enum BackupAction {
    /// Copy the index now and check the copy, next to a running daemon if there is one
    Create {
        /// Backup directory for this one store; created if it is missing
        #[arg(long, value_name = "DIR", env = "RABS_BACKUP_DIR")]
        dir: PathBuf,
        /// Afterwards remove the oldest readable backups beyond N (default: remove none)
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
        keep: Option<u32>,
        /// Afterwards remove the oldest readable backups while all together
        /// exceed BYTES, even below --keep; an index that is larger on its own
        /// is refused (default: no bound)
        #[arg(long, value_name = "BYTES", value_parser = clap::value_parser!(u64).range(1..))]
        max_bytes: Option<u64>,
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
    },
    /// Show the backups, the age of the newest and the last failure (read-only)
    Status {
        /// Backup directory
        #[arg(long, value_name = "DIR", env = "RABS_BACKUP_DIR")]
        dir: PathBuf,
    },
    /// Read one backup completely and compare it with its manifest (read-only)
    Verify {
        /// Backup directory
        #[arg(long, value_name = "DIR", env = "RABS_BACKUP_DIR")]
        dir: PathBuf,
        /// Generation to read (default: the newest readable one)
        #[arg(long, value_name = "N")]
        generation: Option<u64>,
    },
    /// Compare retained history with independently saved evidence, without restoring or serving
    Inspect {
        /// Backup directory
        #[arg(long, value_name = "DIR", env = "RABS_BACKUP_DIR")]
        dir: PathBuf,
        /// Latest generation in the independent backup record
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        generation: u64,
        /// Absolute CAS root as recorded at backup time (never opened)
        #[arg(long, value_name = "PATH")]
        source_root: String,
        /// Expected coordinator cluster
        #[arg(long, value_name = "ID")]
        cluster_id: String,
        /// Database digest from the saved backup receipt
        #[arg(long, value_name = "HEX")]
        database_sha256: String,
    },
}

#[derive(Debug, Serialize)]
struct BackupDto {
    generation: u64,
    database: String,
    created_unix_ms: u64,
    age_seconds: u64,
    source_root: String,
    schema_version: u32,
    cluster_id: String,
    authority_term: u64,
    authority: String,
    /// 32 hexadecimal digits: JSON numbers do not hold 128 bits.
    generation_high_water: String,
    history_position: u64,
    history_sha256: String,
    publications: u64,
    objects: u64,
    live_pins: u64,
    quarantines: u64,
    database_bytes: u64,
    database_sha256: String,
}

impl BackupDto {
    fn new(directory: &Path, manifest: BackupManifest) -> Self {
        let facts = manifest.facts;
        Self {
            generation: manifest.generation,
            database: metadata_backup::generation_path(directory, manifest.generation)
                .join(BACKUP_DATABASE)
                .display()
                .to_string(),
            created_unix_ms: manifest.created_unix_ms,
            age_seconds: age_seconds(manifest.created_unix_ms),
            source_root: manifest.source_root,
            schema_version: facts.schema_version,
            cluster_id: facts.cluster_id,
            authority_term: facts.authority_term,
            authority: facts.authority,
            generation_high_water: format!("{:032x}", facts.generation_high_water),
            history_position: facts.history_position,
            history_sha256: facts.history_sha256,
            publications: facts.publications,
            objects: facts.objects,
            live_pins: facts.live_pins,
            quarantines: facts.quarantines,
            database_bytes: manifest.database_bytes,
            database_sha256: manifest.database_sha256,
        }
    }

    fn line(&self) -> String {
        format!(
            "generation {}: {} s old, {} bytes, {} publications, authority term {}, sha256 {}",
            self.generation,
            self.age_seconds,
            self.database_bytes,
            self.publications,
            self.authority_term,
            self.database_sha256,
        )
    }
}

#[derive(Debug, Serialize)]
struct CreateReceipt {
    backup: BackupDto,
    kept: usize,
    retired: usize,
    /// Generations whose files are missing or have the wrong size.
    unusable: usize,
    /// Leftovers in the directory that could not be removed.
    problems: Vec<String>,
}

#[derive(Debug, Serialize)]
struct InspectionReceipt {
    schema: &'static str,
    backup: BackupDto,
    generations_checked: usize,
    peer_fences: usize,
    operator_resets: usize,
    serving_authorized: bool,
    blobs_verified: bool,
}

#[derive(Debug, Serialize)]
struct UnusableDto {
    generation: u64,
    problem: String,
}

#[derive(Debug, Serialize)]
struct FailureDto {
    failed_unix_ms: u64,
    age_seconds: u64,
    code: String,
    reason: String,
}

impl From<BackupFailure> for FailureDto {
    fn from(failure: BackupFailure) -> Self {
        Self {
            failed_unix_ms: failure.failed_unix_ms,
            age_seconds: age_seconds(failure.failed_unix_ms),
            code: failure.code,
            reason: failure.reason,
        }
    }
}

#[derive(Debug, Serialize)]
struct StatusReceipt {
    schema: &'static str,
    directory: String,
    /// The manifests and file sizes agree. Only `verify` reads the contents.
    contents_read: bool,
    newest_generation: Option<u64>,
    newest_age_seconds: Option<u64>,
    backups: Vec<BackupDto>,
    unusable: Vec<UnusableDto>,
    /// The last failed attempt, unless a backup succeeded after it.
    last_failure: Option<FailureDto>,
}

fn age_seconds(unix_ms: u64) -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|now| u64::try_from(now.as_millis()).ok())
        .map_or(0, |now| now.saturating_sub(unix_ms) / 1000)
}

fn failed(directory: &Path, error: &BackupError) -> ApiError {
    let next = match error {
        BackupError::Source(_) => {
            "Check --cas-root and run this as its owner. If the daemon crashed, start it once so that it recovers the index"
        }
        BackupError::Destination(_) => {
            "Choose a private directory outside the CAS root, and let a running backup or check finish"
        }
        BackupError::ForeignDestination { .. } | BackupError::NotASuccessor { .. } => {
            "The existing backups were kept. Back this store up to a new directory"
        }
        BackupError::TooLarge { .. } => "Raise --max-bytes",
        BackupError::NoSpace { .. } => "Free disk space or choose another disk",
        BackupError::Unsound(_) => {
            "Verify an older generation with --generation, and run rch rabs doctor on the store"
        }
        BackupError::RecoveryRefused(_) => {
            "Keep the store offline and compare the retained generations with the independent backup records"
        }
        BackupError::OtherSchema { .. } => "Verify it with the rch version that made it",
        BackupError::UnknownGeneration(_) => "List the generations with rch rabs backup status",
        BackupError::Cancelled | BackupError::Io(_) => "Fix the reported problem and try again",
    };
    ApiError {
        message: error.to_string(),
        remediation: vec![next.to_owned()],
        ..ApiError::from_code(ErrorCode::InternalStateError)
    }
    .with_context("backup_error", error.code())
    .with_context("backup_directory", directory.display().to_string())
}

pub fn run(action: BackupAction, ctx: &OutputContext) -> anyhow::Result<()> {
    let machine = ctx.is_json() || ctx.is_toon();
    match action {
        BackupAction::Create {
            dir,
            keep,
            max_bytes,
            cas_root,
        } => {
            let root = super::rabs_gc::resolve_cas_root(cas_root.as_deref())?;
            let dir = std::path::absolute(dir)?;
            let limits = BackupLimits {
                keep: keep.map_or(usize::MAX, |keep| keep as usize),
                max_total_bytes: max_bytes.unwrap_or(u64::MAX),
            };
            let report = metadata_backup::create_backup_directory(&root, &dir)
                .and_then(|()| metadata_backup::create_backup(&root, &dir, limits, &|| false))
                .map_err(|error| failed(&dir, &error))?;
            let receipt = CreateReceipt {
                backup: BackupDto::new(&dir, report.manifest),
                kept: report.kept,
                retired: report.retired,
                unusable: report.unusable,
                problems: report.problems,
            };
            if machine {
                ctx.json(&ApiResponse::ok("rabs backup create", &receipt))?;
            } else {
                println!("{}", receipt.backup.line());
                println!("  {}", receipt.backup.database);
                println!(
                    "  kept={} removed={} unusable={}",
                    receipt.kept, receipt.retired, receipt.unusable
                );
                for problem in &receipt.problems {
                    println!("  left in the directory: {problem}");
                }
            }
        }
        BackupAction::Status { dir } => {
            let receipt = status(&dir).map_err(|error| failed(&dir, &error))?;
            if machine {
                ctx.json(&ApiResponse::ok("rabs backup status", &receipt))?;
            } else {
                println!(
                    "{}: {} readable, {} unusable; contents not read, see rch rabs backup verify",
                    receipt.directory,
                    receipt.backups.len(),
                    receipt.unusable.len()
                );
                for backup in &receipt.backups {
                    println!("  {}", backup.line());
                }
                for entry in &receipt.unusable {
                    println!("  generation {}: {}", entry.generation, entry.problem);
                }
                if let Some(failure) = &receipt.last_failure {
                    println!(
                        "  last attempt failed {} s ago ({}): {}",
                        failure.age_seconds, failure.code, failure.reason
                    );
                }
            }
        }
        BackupAction::Verify { dir, generation } => {
            let manifest = metadata_backup::verify_backup(&dir, generation, &|| false)
                .map_err(|error| failed(&dir, &error))?;
            let backup = BackupDto::new(&dir, manifest);
            if machine {
                ctx.json(&ApiResponse::ok("rabs backup verify", &backup))?;
            } else {
                println!("verified {}", backup.line());
            }
        }
        BackupAction::Inspect {
            dir,
            generation,
            source_root,
            cluster_id,
            database_sha256,
        } => {
            let expected = metadata_backup::RecoveryExpectation {
                generation,
                source_root: &source_root,
                cluster_id: &cluster_id,
                database_sha256: &database_sha256,
            };
            let result = metadata_backup::inspect_recovery(&dir, expected, &|| false)
                .map_err(|error| failed(&dir, &error))?;
            let receipt = InspectionReceipt {
                schema: "rch.rabs-backup-inspection.v1",
                backup: BackupDto::new(&dir, result.manifest),
                generations_checked: result.generations_checked,
                peer_fences: result.peer_fences,
                operator_resets: result.operator_resets,
                serving_authorized: false,
                blobs_verified: false,
            };
            if machine {
                ctx.json(&ApiResponse::ok("rabs backup inspect", &receipt))?;
            } else {
                println!("inspected {}", receipt.backup.line());
                println!(
                    "  checked {} generations, {} peer fences and {} operator resets",
                    receipt.generations_checked, receipt.peer_fences, receipt.operator_resets,
                );
                println!("  Keep offline. Blobs and exclusive authority remain unverified.");
            }
        }
    }
    Ok(())
}

fn status(directory: &Path) -> Result<StatusReceipt, BackupError> {
    let mut backups = Vec::new();
    let mut unusable = Vec::new();
    for entry in metadata_backup::list_backups(directory)? {
        match entry.manifest {
            Ok(manifest) => backups.push(BackupDto::new(directory, manifest)),
            Err(problem) => unusable.push(UnusableDto {
                generation: entry.generation,
                problem,
            }),
        }
    }
    let newest = backups.last();
    Ok(StatusReceipt {
        schema: STATUS_SCHEMA,
        directory: directory.display().to_string(),
        contents_read: false,
        newest_generation: newest.map(|backup| backup.generation),
        newest_age_seconds: newest.map(|backup| backup.age_seconds),
        backups,
        unusable,
        last_failure: metadata_backup::last_failure(directory)?.map(Into::into),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser as _;
    use rabs_cas::metadata_store::{RusqliteEngine, SqlMetadataStore};
    use rabs_cas::startup_reconciliation::MountLock;
    use std::os::unix::fs::DirBuilderExt as _;
    use std::sync::Arc;

    /// Parse and dispatch the real command line; the JSON answer or the error.
    fn invoke(args: &[&str]) -> anyhow::Result<serde_json::Value> {
        let stdout = crate::ui::writer::SharedOutputBuffer::new();
        let stderr = crate::ui::writer::SharedOutputBuffer::new();
        let ctx = Arc::new(OutputContext::with_writers(
            crate::ui::context::OutputConfig {
                json: true,
                ..Default::default()
            },
            stdout.as_writer(false),
            stderr.as_writer(false),
        ));
        let line = ["rch", "--json", "rabs", "backup"];
        let cli = crate::Cli::try_parse_from(line.iter().chain(args)).unwrap();
        // The unoptimized dispatch future needs the main thread's stack size.
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(crate::dispatch_command(cli, ctx))
            })
            .unwrap()
            .join()
            .unwrap()?;
        Ok(serde_json::from_str(&stdout.to_string_lossy()).unwrap())
    }

    fn code(error: &anyhow::Error) -> serde_json::Value {
        let error = error.downcast_ref::<ApiError>().expect("an API error");
        serde_json::to_value(error).unwrap()["context"]["backup_error"].clone()
    }

    #[test]
    fn backup_inspect_checks_external_evidence_without_opening_the_source() {
        use rabs_cas::metadata_store::{AuthorityRow, RabsMetadataStore};
        use rabs_protocol::authority::{ClusterId, CoordinatorAuthority, CoordinatorIncarnationId};

        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let root = base.join("cas");
        let dir = base.join("backups");
        let directory = dir.to_str().unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        {
            let engine = RusqliteEngine::open(&root.join("meta.sqlite")).unwrap();
            let mut store = SqlMetadataStore::open(engine).unwrap();
            let authority = CoordinatorAuthority {
                cluster_id: ClusterId("local".into()),
                credential_generation: 1,
                term: 1,
                incarnation_id: CoordinatorIncarnationId(77),
            };
            store
                .acquire_authority(&AuthorityRow {
                    digest: rabs_cas::publication::authority_digest(&authority),
                    cluster_id: "local".into(),
                    incarnation: 77,
                    term: 1,
                    acquired_seq: 1,
                })
                .unwrap();
        }
        let source = root.to_str().unwrap();
        let created = invoke(&["create", "--dir", directory, "--cas-root", source]).unwrap();
        let saved = &created["data"]["backup"];
        std::fs::rename(&root, base.join("offline")).unwrap();
        let inspect = |digest: &str| {
            invoke(&[
                "inspect",
                "--dir",
                directory,
                "--generation",
                "1",
                "--source-root",
                source,
                "--cluster-id",
                "local",
                "--database-sha256",
                digest,
            ])
        };
        let result = inspect(saved["database_sha256"].as_str().unwrap()).unwrap();
        assert_eq!(result["command"], "rabs backup inspect");
        let data = &result["data"];
        assert_eq!(data["schema"], "rch.rabs-backup-inspection.v1");
        assert_eq!(data["backup"]["database_sha256"], saved["database_sha256"]);
        assert_eq!(data["generations_checked"], 1);
        assert_eq!(data["serving_authorized"], false);
        assert_eq!(data["blobs_verified"], false);
        assert_eq!(
            code(&inspect(&"0".repeat(64)).unwrap_err()),
            "recovery-refused"
        );
        assert!(!root.exists());
        assert!(
            crate::Cli::try_parse_from(["rch", "rabs", "backup", "inspect", "--dir", directory])
                .is_err()
        );
    }

    #[test]
    fn backups_are_made_next_to_the_owner_listed_and_checked() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().canonicalize().unwrap();
        let root = base.join("cas");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .unwrap();
        // The daemon's exclusive mount and its open index.
        let _owner = MountLock::acquire(&root).unwrap();
        let _store =
            SqlMetadataStore::open(RusqliteEngine::open(&root.join("meta.sqlite")).unwrap())
                .unwrap();
        let (root, dir) = (root.to_str().unwrap(), base.join("backups"));
        let dir = dir.to_str().unwrap();
        for generation in 1..=5 {
            let made = invoke(&["create", "--dir", dir, "--cas-root", root]).unwrap();
            assert_eq!(made["command"], "rabs backup create");
            assert_eq!(made["data"]["backup"]["generation"], generation);
            // Without --keep a manual backup removes nothing.
            assert_eq!(made["data"]["kept"], generation);
        }
        let made = invoke(&["create", "--dir", dir, "--cas-root", root, "--keep", "2"]).unwrap();
        assert_eq!(made["data"]["retired"], 4);

        let status = invoke(&["status", "--dir", dir]).unwrap()["data"].take();
        assert_eq!(status["schema"], STATUS_SCHEMA);
        assert_eq!(status["newest_generation"], 6);
        assert!(status["newest_age_seconds"].as_u64().unwrap() < 600);
        assert_eq!(status["backups"].as_array().unwrap().len(), 2);
        assert!(status["last_failure"].is_null());
        assert_eq!(status["contents_read"], false);

        let mut verified = invoke(&["verify", "--dir", dir]).unwrap()["data"].take();
        let mut listed = status["backups"][1].clone();
        for backup in [&mut verified, &mut listed] {
            // The only value that depends on when somebody asks.
            assert!(backup["age_seconds"].take().is_u64());
        }
        assert_eq!(verified, listed);
        let copy = PathBuf::from(verified["database"].as_str().unwrap());
        let mut bytes = std::fs::read(&copy).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&copy, bytes).unwrap();
        let error = invoke(&["verify", "--dir", dir]).unwrap_err();
        assert_eq!(code(&error), "unsound", "{error}");
        invoke(&["verify", "--dir", dir, "--generation", "5"]).unwrap();

        let create = ["create", "--dir", dir, "--cas-root", root];
        let refused = [&create[..], &["--max-bytes", "1"]].concat();
        assert_eq!(code(&invoke(&refused).unwrap_err()), "too-large");
        let status = invoke(&["status", "--dir", dir]).unwrap()["data"].take();
        assert_eq!(status["last_failure"]["code"], "too-large");
        assert_eq!(status["newest_generation"], 6);
        let missing = base.join("missing");
        let missing = missing.to_str().unwrap();
        let error = invoke(&["status", "--dir", missing]).unwrap_err();
        assert_eq!(code(&error), "io");
        let error = invoke(&["create", "--dir", dir, "--cas-root", missing]).unwrap_err();
        assert_eq!(code(&error), "source-unavailable");
        for bad in [["--keep", "0"], ["--max-bytes", "0"]] {
            let line = ["rch", "rabs", "backup", "create", "--dir", dir];
            assert!(crate::Cli::try_parse_from(line.iter().chain(&bad)).is_err());
        }
    }
}
