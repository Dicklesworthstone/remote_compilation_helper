//! Bounded, read-only metadata and verification of a single CAS object.
//!
//! Inspection keeps one metadata snapshot and reports physical observations.
//! It never repairs a copy, changes quarantine, or authorizes serving.

use std::path::{Path, PathBuf};

use clap::Subcommand;
use rabs_cas::object_verification::{
    self, DEFAULT_MAX_READ_BYTES, DEFAULT_MAX_REPLICAS, MAX_READ_BYTES, MAX_REPLICAS,
    ObjectStatReport, VerifyLimits, VerifyReport,
};
use rch_common::ApiResponse;
use serde::Serialize;

use crate::ui::context::OutputContext;

const VERIFY_SCHEMA: &str = "rch.rabs-object-verify.v1";
const STAT_SCHEMA: &str = "rch.rabs-object-stat.v1";

/// Read-only operations on one logical object.
#[derive(Debug, Subcommand)]
pub enum ObjectAction {
    /// Show recorded size, replica counts and holds without reading payloads
    Stat {
        /// Complete ATP object key (rabs.object.sha256.v1: followed by 64 lowercase hex digits)
        #[arg(value_name = "OBJECT_KEY")]
        object_key: String,
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
        /// Replica detail limit; zero still reports complete recorded counts
        #[arg(
            long,
            value_name = "N",
            default_value_t = DEFAULT_MAX_REPLICAS as u32,
            value_parser = clap::value_parser!(u32).range(0..=MAX_REPLICAS as i64)
        )]
        max_replicas: u32,
    },
    /// Verify recorded replicas without draining the owner or changing the store
    Verify {
        /// Complete ATP object key (rabs.object.sha256.v1: followed by 64 lowercase hex digits)
        #[arg(value_name = "OBJECT_KEY")]
        object_key: String,
        /// CAS root directory (default: rabsd's state dir)
        #[arg(long, value_name = "DIR")]
        cas_root: Option<PathBuf>,
        /// Maximum replicas to inspect; omitted replicas are reported as truncated
        #[arg(
            long,
            value_name = "N",
            default_value_t = DEFAULT_MAX_REPLICAS as u32,
            value_parser = clap::value_parser!(u32).range(0..=MAX_REPLICAS as i64)
        )]
        max_replicas: u32,
        /// Total payload/index bytes to read; zero performs no content reads
        #[arg(
            long,
            value_name = "BYTES",
            default_value_t = DEFAULT_MAX_READ_BYTES,
            value_parser = clap::value_parser!(u64).range(0..=MAX_READ_BYTES)
        )]
        max_bytes: u64,
    },
}

#[derive(Debug, Serialize)]
struct ReplicaStatDto {
    store_path: String,
    encoding_profile: String,
    verified_seq: Option<u64>,
    durable: bool,
    quarantined: bool,
}

#[derive(Debug, Serialize)]
struct ObjectStatReceipt {
    schema: &'static str,
    cas_root: String,
    object_key: String,
    known_object: bool,
    logical_size: Option<u64>,
    logical_quarantined: bool,
    metadata_only: bool,
    serving_authorization_evaluated: bool,
    replicas_total: u64,
    replicas_durable: u64,
    replicas_quarantined: u64,
    replicas_truncated: bool,
    replicas: Vec<ReplicaStatDto>,
}

impl ObjectStatReceipt {
    fn from_report(root: &Path, report: ObjectStatReport) -> Self {
        Self {
            schema: STAT_SCHEMA,
            cas_root: root.display().to_string(),
            object_key: report.object_key,
            known_object: report.logical_size.is_some(),
            logical_size: report.logical_size,
            logical_quarantined: report.logical_quarantined,
            metadata_only: true,
            serving_authorization_evaluated: false,
            replicas_total: report.replicas_total,
            replicas_durable: report.replicas_durable,
            replicas_quarantined: report.replicas_quarantined,
            replicas_truncated: report.replicas_truncated,
            replicas: report
                .replicas
                .into_iter()
                .map(|replica| ReplicaStatDto {
                    store_path: replica.store_path,
                    encoding_profile: replica.encoding_profile,
                    verified_seq: replica.verified_seq,
                    durable: replica.durable,
                    quarantined: replica.quarantined,
                })
                .collect(),
        }
    }
}

fn stat_receipt(root: &Path, key: &str, max_replicas: usize) -> anyhow::Result<ObjectStatReceipt> {
    object_verification::validate_object_key(key)?;
    VerifyLimits {
        max_replicas,
        max_read_bytes: 0,
    }
    .validate()?;
    let mut store = super::rabs_gc::open_store(root)?;
    let report = object_verification::stat_object(&mut store, key, max_replicas)?;
    Ok(ObjectStatReceipt::from_report(root, report))
}

fn run_stat(
    object_key: &str,
    cas_root: Option<&Path>,
    max_replicas: usize,
    ctx: &OutputContext,
) -> anyhow::Result<()> {
    let root = super::rabs_gc::resolve_cas_root(cas_root)?;
    let receipt = stat_receipt(&root, object_key, max_replicas)?;
    if ctx.is_json() || ctx.is_toon() {
        ctx.json(&ApiResponse::ok("rabs object stat", &receipt))?;
    } else {
        println!(
            "rabs object stat {}: known={} logical_size={} logical_quarantined={}",
            receipt.object_key,
            receipt.known_object,
            receipt
                .logical_size
                .map_or_else(|| "unknown".to_owned(), |size| size.to_string()),
            receipt.logical_quarantined,
        );
        println!(
            "  recorded replicas: total={} durable={} quarantined={} listed={} truncated={}",
            receipt.replicas_total,
            receipt.replicas_durable,
            receipt.replicas_quarantined,
            receipt.replicas.len(),
            receipt.replicas_truncated,
        );
        for replica in &receipt.replicas {
            println!(
                "  {:?} profile={:?} verified_seq={:?} durable={} quarantined={}",
                replica.store_path,
                replica.encoding_profile,
                replica.verified_seq,
                replica.durable,
                replica.quarantined,
            );
        }
        println!("  metadata only; use object verify to check recorded payloads");
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct ReplicaVerificationDto {
    store_path: String,
    encoding_profile: String,
    quarantined: bool,
    outcome: &'static str,
    read_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'static str>,
}

/// A completed inspection is not a claim that every copy is healthy or usable.
#[derive(Debug, Serialize)]
struct ObjectVerifyReceipt {
    schema: &'static str,
    cas_root: String,
    object_key: String,
    known_object: bool,
    logical_quarantined: bool,
    replicas_truncated: bool,
    max_replicas: usize,
    max_read_bytes: u64,
    read_bytes: u64,
    replicas: Vec<ReplicaVerificationDto>,
}

impl ObjectVerifyReceipt {
    fn from_report(root: &Path, limits: VerifyLimits, report: VerifyReport) -> Self {
        Self {
            schema: VERIFY_SCHEMA,
            cas_root: root.display().to_string(),
            object_key: report.object_key,
            known_object: report.known_object,
            logical_quarantined: report.logical_quarantined,
            replicas_truncated: report.replicas_truncated,
            max_replicas: limits.max_replicas,
            max_read_bytes: limits.max_read_bytes,
            read_bytes: report.read_bytes,
            replicas: report
                .replicas
                .into_iter()
                .map(|replica| ReplicaVerificationDto {
                    store_path: replica.store_path,
                    encoding_profile: replica.encoding_profile,
                    quarantined: replica.quarantined,
                    outcome: replica.outcome.as_str(),
                    read_bytes: replica.read_bytes,
                    detail: replica.detail,
                })
                .collect(),
        }
    }
}

fn verification_receipt(
    root: &Path,
    object_key: &str,
    limits: VerifyLimits,
) -> anyhow::Result<ObjectVerifyReceipt> {
    // Validate before opening the index. Inspection never bootstraps a store.
    limits.validate()?;
    object_verification::validate_object_key(object_key)?;
    let mut store = super::rabs_gc::open_store(root)?;
    let report = object_verification::verify_object(&mut store, root, object_key, limits)?;
    Ok(ObjectVerifyReceipt::from_report(root, limits, report))
}

pub fn run(action: ObjectAction, ctx: &OutputContext) -> anyhow::Result<()> {
    let (object_key, cas_root, max_replicas, max_bytes) = match action {
        ObjectAction::Stat {
            object_key,
            cas_root,
            max_replicas,
        } => {
            return run_stat(&object_key, cas_root.as_deref(), max_replicas as usize, ctx);
        }
        ObjectAction::Verify {
            object_key,
            cas_root,
            max_replicas,
            max_bytes,
        } => (object_key, cas_root, max_replicas, max_bytes),
    };
    let root = super::rabs_gc::resolve_cas_root(cas_root.as_deref())?;
    let receipt = verification_receipt(
        &root,
        &object_key,
        VerifyLimits {
            max_replicas: max_replicas as usize,
            max_read_bytes: max_bytes,
        },
    )?;
    if ctx.is_json() || ctx.is_toon() {
        ctx.json(&ApiResponse::ok("rabs object verify", &receipt))?;
    } else {
        println!(
            "rabs object verify {}: known={} logical_quarantined={} replicas={} truncated={} read_bytes={}",
            receipt.object_key,
            receipt.known_object,
            receipt.logical_quarantined,
            receipt.replicas.len(),
            receipt.replicas_truncated,
            receipt.read_bytes,
        );
        for replica in &receipt.replicas {
            println!(
                "  {} profile={} quarantined={} read_bytes={} {}{}",
                replica.outcome,
                replica.encoding_profile,
                replica.quarantined,
                replica.read_bytes,
                replica.store_path,
                replica
                    .detail
                    .map_or(String::new(), |detail| format!(" ({detail})")),
            );
        }
    }
    Ok(())
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use clap::Parser as _;
    use rabs_cas::digest_set::{DigestRequest, digest_set};
    use rabs_cas::metadata_store::{
        QuarantineScope, RabsMetadataStore, RusqliteEngine, SqlMetadataStore, digest_key,
    };
    use rabs_cas::startup_reconciliation::MountLock;
    use std::collections::BTreeSet;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::sync::Arc;

    fn writer(root: &Path) -> SqlMetadataStore<RusqliteEngine> {
        SqlMetadataStore::open(RusqliteEngine::open(&root.join("meta.sqlite")).unwrap()).unwrap()
    }

    async fn invoke(action: &str, root: &Path, key: &str, extra: &[&str]) -> serde_json::Value {
        let mut args = vec![
            "rch".to_owned(),
            "--json".to_owned(),
            "rabs".to_owned(),
            "object".to_owned(),
            action.to_owned(),
            key.to_owned(),
            "--cas-root".to_owned(),
            root.to_str().unwrap().to_owned(),
        ];
        args.extend(extra.iter().map(|arg| (*arg).to_owned()));
        let cli = crate::Cli::try_parse_from(args).unwrap();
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
        // `rch` awaits dispatch_command on the process's main thread (8 MiB
        // stack). A test thread has 2 MiB, which the unoptimized dispatch
        // future overflows, so dispatch on a thread with the main thread's
        // stack and wait for it without blocking this test's runtime.
        let (sender, receiver) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("rabs-object-cli".to_owned())
            .stack_size(8 * 1024 * 1024)
            .spawn(move || {
                let result = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("build the CLI runtime")
                    .block_on(crate::dispatch_command(cli, ctx));
                let _ = sender.send(result);
            })
            .unwrap();
        receiver.await.unwrap().unwrap();
        assert!(stderr.to_string_lossy().is_empty());
        serde_json::from_str(&stdout.to_string_lossy()).unwrap()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn object_verify_dispatch_reads_live_wal_without_releasing_holds_or_repairing() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        // An exclusive mount refuses a group-writable root; a tempdir follows
        // the umask (002 for non-root).
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = MountLock::acquire(&root).unwrap();
        std::fs::create_dir(root.join("blobs")).unwrap();
        let bytes = b"independently verified logical bytes";
        let digest = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let key = digest_key(&digest);
        std::fs::write(root.join("blobs/a-healthy"), bytes).unwrap();
        std::fs::write(root.join("blobs/b-corrupt"), b"corrupt copy is evidence").unwrap();
        let mut store = writer(&root);
        for path in ["blobs/a-healthy", "blobs/b-corrupt"] {
            store
                .record_object_location(&digest, bytes.len() as u64, path, Some(1), "raw-v1", true)
                .unwrap();
        }
        store
            .add_quarantine(QuarantineScope::Location, "blobs/a-healthy", "trust-review")
            .unwrap();
        store
            .add_quarantine(QuarantineScope::LogicalObject, &key, "trust-review")
            .unwrap();
        let before = store.differential_snapshot().unwrap();

        // Exercise actual CLI parsing, dispatch, read snapshot, verification
        // and JSON output while the daemon-style mount and WAL writer live.
        let response = invoke("verify", &root, &key, &[]).await;
        assert_eq!(response["success"], true);
        let report = &response["data"];
        assert_eq!(report["schema"], VERIFY_SCHEMA);
        assert_eq!(report["known_object"], true);
        assert_eq!(report["logical_quarantined"], true);
        assert_eq!(report["replicas_truncated"], false);
        assert_eq!(report["replicas"][0]["outcome"], "verified-logical");
        assert_eq!(report["replicas"][0]["quarantined"], true);
        assert_eq!(report["replicas"][1]["outcome"], "corrupt");
        assert!(report.get("repair_receipt_id").is_none());
        let stat = invoke("stat", &root, &key, &["--max-replicas", "1"]).await;
        assert_eq!(stat["command"], "rabs object stat");
        assert_eq!(stat["data"]["schema"], STAT_SCHEMA);
        assert_eq!(stat["data"]["logical_size"], bytes.len() as u64);
        assert_eq!(stat["data"]["metadata_only"], true);
        assert_eq!(stat["data"]["serving_authorization_evaluated"], false);
        assert_eq!(stat["data"]["replicas_total"], 2);
        assert_eq!(stat["data"]["replicas_durable"], 2);
        assert_eq!(stat["data"]["replicas_quarantined"], 1);
        assert_eq!(stat["data"]["replicas_truncated"], true);
        assert_eq!(stat["data"]["replicas"][0]["verified_seq"], 1);
        assert_eq!(store.differential_snapshot().unwrap(), before);
        assert_eq!(std::fs::read(root.join("blobs/a-healthy")).unwrap(), bytes);
        assert_eq!(
            std::fs::read(root.join("blobs/b-corrupt")).unwrap(),
            b"corrupt copy is evidence"
        );
        assert!(
            MountLock::acquire(&root).is_err(),
            "inspection retains the live owner"
        );
        drop(owner);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn object_verify_closed_index_preserves_bytes_and_reports_zero_budget() {
        let directory = tempfile::Builder::new()
            .prefix("object?#%")
            .tempdir()
            .unwrap();
        let root = directory.path().canonicalize().unwrap();
        std::fs::create_dir(root.join("blobs")).unwrap();
        let bytes = b"bounded inspection payload";
        let digest = digest_set(bytes, DigestRequest::default(), None)
            .unwrap()
            .atp_content_id;
        let key = digest_key(&digest);
        std::fs::write(root.join("blobs/raw"), bytes).unwrap();
        let mut store = writer(&root);
        store
            .record_object_location(
                &digest,
                bytes.len() as u64,
                "blobs/raw",
                Some(1),
                "raw-v1",
                true,
            )
            .unwrap();
        drop(store);
        let index = root.join("meta.sqlite");
        std::fs::set_permissions(&index, std::fs::Permissions::from_mode(0o400)).unwrap();
        let capture = || {
            let metadata = index.metadata().unwrap();
            let names: BTreeSet<_> = root
                .read_dir()
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            (
                std::fs::read(&index).unwrap(),
                names,
                metadata.ino(),
                metadata.mode(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            )
        };
        let before = capture();
        let omitted = invoke("verify", &root, &key, &["--max-replicas", "0"]).await;
        assert_eq!(omitted["data"]["known_object"], true);
        assert_eq!(omitted["data"]["replicas_truncated"], true);
        assert_eq!(omitted["data"]["read_bytes"], 0);
        assert_eq!(omitted["data"]["replicas"], serde_json::json!([]));
        let unread = invoke("verify", &root, &key, &["--max-bytes", "0"]).await;
        assert_eq!(unread["data"]["replicas"][0]["outcome"], "budget-exhausted");
        assert_eq!(unread["data"]["read_bytes"], 0);
        let verified = invoke("verify", &root, &key, &[]).await;
        assert_eq!(
            verified["data"]["replicas"][0]["outcome"],
            "verified-logical"
        );
        let stat = invoke("stat", &root, &key, &["--max-replicas", "0"]).await;
        assert_eq!(stat["data"]["replicas_total"], 1);
        assert_eq!(stat["data"]["replicas_truncated"], true);
        assert_eq!(stat["data"]["replicas"], serde_json::json!([]));
        let absent_key = digest_key(
            &digest_set(b"unknown", DigestRequest::default(), None)
                .unwrap()
                .atp_content_id,
        );
        let absent = invoke("stat", &root, &absent_key, &[]).await;
        assert_eq!(absent["data"]["known_object"], false);
        assert_eq!(absent["data"]["logical_size"], serde_json::Value::Null);
        assert_eq!(absent["data"]["replicas_total"], 0);
        assert_eq!(capture(), before);
        assert_eq!(std::fs::read(root.join("blobs/raw")).unwrap(), bytes);
    }

    #[test]
    fn object_verify_rejects_invalid_identity_and_excessive_limits_before_opening() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("absent-store");
        let key = digest_key(
            &digest_set(b"key", DigestRequest::default(), None)
                .unwrap()
                .atp_content_id,
        );
        assert!(verification_receipt(&root, "not-an-object-key", VerifyLimits::default()).is_err());
        assert!(stat_receipt(&root, "not-an-object-key", 0).is_err());
        assert!(stat_receipt(&root, &key, MAX_REPLICAS + 1).is_err());
        assert!(
            verification_receipt(
                &root,
                &key,
                VerifyLimits {
                    max_replicas: MAX_REPLICAS + 1,
                    ..VerifyLimits::default()
                },
            )
            .is_err()
        );
        for (flag, value) in [
            ("--max-replicas", (MAX_REPLICAS + 1).to_string()),
            ("--max-bytes", (MAX_READ_BYTES + 1).to_string()),
        ] {
            assert!(
                crate::Cli::try_parse_from(
                    ["rch", "rabs", "object", "verify", &key, flag, &value,]
                )
                .is_err()
            );
        }
        assert!(!root.exists());
    }
}
