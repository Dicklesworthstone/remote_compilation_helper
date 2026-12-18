//! Executable R013 handbook verification suite against packaged Rust entry points.
//!
//! Never treats a markdown heading match as execution: exercises the compiled `rch`
//! binary in isolated temporary directories across every advertised incident path,
//! comparing both `--json` envelopes and human-readable guidance, recording exact
//! revisions, outcomes, actor receipts, observed state transitions, affected scopes,
//! refusals, manual recovery + restore proof, and return to normal.
#![cfg(unix)]
#![forbid(unsafe_code)]

use rabs_cas::blob_store::{
    BlobStoreLayout, DurabilityPolicy, PutLimits, PutOutcome, put_if_absent,
};
use rabs_cas::digest_set::{DigestRequest, StreamingObjectWriter};
use rabs_cas::metadata_store::{
    ActionEntryRow, AuthorityRow, PublicationRow, QuarantineScope, RabsMetadataStore,
    ResultKindTag, RusqliteEngine, SqlMetadataStore, digest_key,
};
use rabs_key::action_key::compute_action_key;
use rabs_protocol::compat_doctor::CURRENT_WRAPPER_CONTRACT;
use rabs_protocol::descriptor::{ActionClass, ActionDescriptor};
use rabs_protocol::incident_bundle::{
    COMPILED_RABS_HANDBOOK, REQUIRED_DOCUMENTATION_SET, verify_required_documentation_set,
};
use rabs_protocol::result_identity::{DigestAlgorithm, TypedDigest};
use rabs_protocol::schema_registry::registry_fingerprint;
use serde_json::{Value, json};
use std::io::{BufRead as _, BufReader, Cursor, Write as _};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tempfile::TempDir;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn rch_bin() -> &'static str {
    env!("CARGO_BIN_EXE_rch")
}

fn run_rch(args: &[&str], env_overrides: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(rch_bin());
    cmd.args(args)
        .env_remove("RABS_STATE_DIR")
        .env_remove("RABS_SOCKET_PATH")
        .env("NO_COLOR", "1");
    for &(k, v) in env_overrides {
        cmd.env(k, v);
    }
    cmd.output().expect("spawn packaged rch binary")
}

fn parse_json_stdout(output: &Output, context: &str) -> Value {
    // Validate the wire bytes. Lossy decoding could turn an invalid path
    // inside a JSON string into a different, apparently valid one.
    serde_json::from_slice(&output.stdout)
        .map_err(|error| {
            format!(
                "{context}: {error}\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
        .expect("packaged rch must emit a single UTF-8 JSON document")
}

fn td(domain: &'static str, seed: u8) -> TypedDigest {
    TypedDigest {
        algorithm: DigestAlgorithm::Sha256V1,
        domain,
        bytes: [seed; 32],
    }
}

fn sample_descriptor(toolchain_seed: u8) -> ActionDescriptor {
    ActionDescriptor {
        key_epoch: 1,
        projection_epoch: 1,
        action_class: ActionClass::RustcDependencyCompile,
        normalized_invocation: td("rabs.invocation.v1", 11),
        virtual_working_directory: td("rabs.virtual-cwd.v1", 12),
        action_inputs: td("rabs.inputs.v1", 13),
        negative_dependencies: td("rabs.negdeps.v1", 14),
        dependency_inputs: td("rabs.dependencies.v1", 15),
        toolchain: td("rabs.toolchain-contract.v1", toolchain_seed),
        output_platform: td("rabs.output-platform.v1", 17),
        environment: td("rabs.environment.v1", 18),
        sandbox_semantic_policy: td("rabs.sandbox-policy.v1", 19),
        build_path_semantic_policy: td("rabs.build-path-policy.v1", 20),
        execution_semantics: td("rabs.execution-semantics.v1", 21),
        output_declarations: td("rabs.outputs.v1", 22),
    }
}

fn compute_raw_content_id(bytes: &[u8]) -> TypedDigest {
    let mut writer = StreamingObjectWriter::new(DigestRequest::default(), None);
    writer.write(bytes).expect("hash payload");
    writer.finish().expect("finish payload hash").atp_content_id
}

#[derive(Clone)]
enum FleetPeerMode {
    Healthy {
        build_identity: String,
    },
    SkewedProtocol {
        coordinator_range: String,
        peer_range: String,
    },
    StaleLegacyNoCompat,
}

struct EphemeralPeer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl EphemeralPeer {
    fn start(mode: FleetPeerMode) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral tcp peer");
        let addr = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let m = mode.clone();
                        thread::spawn(move || serve_peer(stream, m));
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for EphemeralPeer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn serve_peer(stream: std::net::TcpStream, mode: FleetPeerMode) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut writer = stream;
    let mut line = String::new();
    if reader.read_line(&mut line).unwrap_or(0) == 0 {
        return;
    }
    match mode {
        FleetPeerMode::SkewedProtocol {
            coordinator_range,
            peer_range,
        } => {
            let refusal = json!({
                "kind": "refusal",
                "reason": "version",
                "detail": format!("coordinator speaks {coordinator_range}, node speaks {peer_range}"),
            });
            let _ = writeln!(writer, "{refusal}");
            let _ = writer.flush();
        }
        FleetPeerMode::StaleLegacyNoCompat => {
            let hello_ok = json!({
                "kind": "hello-ok",
                "transport": 1,
                "application": 1,
            });
            let _ = writeln!(writer, "{hello_ok}");
            let _ = writer.flush();
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) > 0 {
                let refusal = json!({
                    "kind": "refusal",
                    "reason": "unknown-frame",
                    "detail": "compat-info",
                });
                let _ = writeln!(writer, "{refusal}");
                let _ = writer.flush();
            }
        }
        FleetPeerMode::Healthy { build_identity } => {
            let hello_ok = json!({
                "kind": "hello-ok",
                "transport": 1,
                "application": 1,
            });
            let _ = writeln!(writer, "{hello_ok}");
            let _ = writer.flush();
            line.clear();
            if reader.read_line(&mut line).unwrap_or(0) > 0 {
                let fp = registry_fingerprint();
                let compat = json!({
                    "kind": "compat-info",
                    "transport": {"minimum_compatible": 1, "current": 1},
                    "application": {"minimum_compatible": 1, "current": 1},
                    "schema_fingerprint": fp,
                    "schema_fingerprint_hex": format!("{fp:#018x}"),
                    "wrapper_contract": CURRENT_WRAPPER_CONTRACT,
                    "build_identity": build_identity,
                    "version": env!("CARGO_PKG_VERSION"),
                });
                let _ = writeln!(writer, "{compat}");
                let _ = writer.flush();
            }
        }
    }
}

fn isolated_cli(cwd: &Path) -> Command {
    let mut command = Command::new(rch_bin());
    command
        .env_clear()
        .current_dir(cwd)
        .env("HOME", cwd)
        .env("XDG_CONFIG_HOME", cwd.join(".config"))
        .env("XDG_CACHE_HOME", cwd.join("cli-cache"))
        .env("RCH_NO_UPDATE_CHECK", "1")
        .env("RCH_NO_SELF_HEALING", "1")
        .arg("--json");
    command
}

#[test]
fn rabs_state_fleet_doctor_selects_the_daemon_socket_before_probing() {
    // The decoy and probed sockets live under this root; a worker's TMPDIR
    // inside the project mirror is too long for sun_path.
    let dir = rch_common::testing::short_socket_dir();
    let root = dir.path();
    let decoy = std::os::unix::net::UnixListener::bind(root.join("rabsd.sock")).unwrap();
    decoy.set_nonblocking(true).unwrap();
    let doctor = || {
        let mut command = isolated_cli(root);
        command.env("XDG_RUNTIME_DIR", root).args([
            "doctor",
            "--fleet",
            "--fleet-timeout-ms",
            "100",
        ]);
        command
    };
    let probe = |command: &mut Command, socket: &Path| {
        let output = command.output().unwrap();
        let report = parse_json_stdout(&output, "fleet coordinator");
        assert_eq!(report["command"], "doctor.fleet");
        assert_eq!(
            report["data"]["coordinator"]["endpoint"],
            format!("unix://{}", socket.display())
        );
        assert_eq!(report["data"]["healthy"], false);
    };
    probe(&mut doctor(), &root.join(".cache/rch/rabsd.sock"));
    let policy = root.join(std::ffi::OsStr::from_bytes(b"policy-\xff.toml"));
    let socket = root.join("configured.sock");
    std::fs::write(
        &policy,
        format!("[rabs]\nsocket_path = {:?}\n", socket.to_str().unwrap()),
    )
    .unwrap();
    probe(doctor().env("RABS_CONFIG", &policy), &socket);
    let override_path = root.join("override.sock");
    probe(
        doctor()
            .env("RABS_CONFIG", &policy)
            .env("RABS_SOCKET_PATH", &override_path),
        &override_path,
    );
    for contents in [
        b"[rabs]\n#\xff".as_slice(),
        b"[rabs",
        b"[rabs]\nsocket_path = 42",
    ] {
        std::fs::write(&policy, contents).unwrap();
        let output = doctor().env("RABS_CONFIG", &policy).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let report = parse_json_stdout(&output, "invalid coordinator config");
        assert_eq!(report["success"], false);
        assert_eq!(report["error"]["code"], "RCH-E004");
        assert!(report["data"].is_null());
    }
    assert_eq!(
        decoy.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn rabs_state_refuses_ambiguous_defaults_before_inspection_or_mutation() {
    let dir = TempDir::new().unwrap();
    let cwd = dir.path();
    let default = cwd.join(".cache/rch/rabs-state");
    // Both old fallbacks are real, writable stores. A zero-budget GC run
    // still records a new sequence number in whichever one it selects.
    let stores = [cwd.join("cas"), default.join("cas")];
    for root in &stores {
        BlobStoreLayout::open(root).unwrap();
        let engine = RusqliteEngine::open(&root.join("meta.sqlite")).unwrap();
        SqlMetadataStore::open(engine).unwrap();
    }
    let snapshot = || {
        stores.each_ref().map(|root| {
            let output = isolated_cli(cwd)
                .args(["rabs", "gc", "history", "--cas-root"])
                .arg(root)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let history = parse_json_stdout(&output, "explicit history");
            assert_eq!(history["data"]["count"], 0);
            std::fs::read(root.join("meta.sqlite")).unwrap()
        })
    };
    let before = snapshot();
    for (variable, value) in [
        ("RABS_STATE_DIR", Some("")),
        ("RABS_STATE_DIR", Some(".")),
        ("HOME", Some("")),
        ("HOME", Some("relative")),
        ("HOME", None),
    ] {
        for args in [
            &["telemetry"][..],
            &["doctor"],
            &["gc", "run", "--budget", "0"],
            &["mode", "show"],
            &["mode", "set", "record-only"],
        ] {
            // A regression with no HOME could reach a shared /tmp store.
            // Check that case with a non-mutating command only.
            if value.is_none() && args != ["mode", "show"] {
                continue;
            }
            let mut command = isolated_cli(cwd);
            match value {
                Some(path) => command.env(variable, path),
                None => command.env_remove(variable),
            };
            let output = command.arg("rabs").args(args).output().unwrap();
            assert_eq!(output.status.code(), Some(1), "{args:?}: {output:?}");
            let report = parse_json_stdout(&output, "ambiguous state");
            assert_eq!(report["success"], false);
            assert!(report["data"].is_null());
            assert_eq!(report["error"]["code"], "RCH-E004", "{report}");
            assert!(
                report["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains(variable),
                "{report}"
            );
        }
    }
    assert!(
        snapshot() == before,
        "refused command changed a CAS database"
    );
    for root in [cwd, default.as_path()] {
        assert!(
            !root
                .join(rabs_cas::rollout_config::ROLLOUT_CONFIG_FILE_NAME)
                .exists()
        );
    }
    assert!(!cwd.join("relative/.cache/rch/rabs-state").exists());

    // Only an explicit operator flag may select a relative store.
    for args in [
        ["gc", "history", "--cas-root", "cas"],
        ["mode", "show", "--state-dir", "."],
    ] {
        let output = isolated_cli(cwd)
            .env("RABS_STATE_DIR", "")
            .arg("rabs")
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {output:?}");
        assert_eq!(parse_json_stdout(&output, "explicit root")["success"], true);
    }
    for args in [
        ["gc", "history", "--cas-root", ""],
        ["mode", "show", "--state-dir", ""],
    ] {
        let output = isolated_cli(cwd).arg("rabs").args(args).output().unwrap();
        assert!(!output.status.success(), "{args:?}: {output:?}");
        let report = parse_json_stdout(&output, "empty explicit root");
        assert_eq!(report["error"]["code"], "RCH-E004");
    }
}

#[test]
fn rabs_telemetry_selects_the_requested_store_and_never_falls_back_on_error() {
    let home = TempDir::new().unwrap();
    let default = home.path().join(".cache/rch/rabs-state/cas");
    let state = home.path().join("worker state");
    let worker = state.join("cas");
    let missing = home.path().join("offline");
    let payload = include_bytes!("../../Cargo.lock");

    // Both stores are valid. Only the worker has a published object, so a
    // plausible path printed above totals from the wrong store cannot pass.
    for root in [&default, &worker] {
        let layout = BlobStoreLayout::open(root).unwrap();
        let engine = RusqliteEngine::open(&root.join("meta.sqlite")).unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        if root == worker.as_path() {
            put_if_absent(
                &layout,
                &mut store,
                &compute_raw_content_id(payload),
                &mut Cursor::new(payload.as_slice()),
                PutLimits::default(),
                DurabilityPolicy::FULL,
            )
            .expect("publish worker input");
        }
    }

    let inspect = |state_dir: Option<&Path>, cas_root: Option<&Path>, success: bool| {
        let mut command = isolated_cli(home.path());
        command.args(["rabs", "telemetry"]);
        if let Some(dir) = state_dir {
            command.env("RABS_STATE_DIR", dir);
        }
        if let Some(root) = cas_root {
            command.arg("--cas-root").arg(root);
        }
        let output = command.output().expect("run rch rabs telemetry");
        assert_eq!(
            output.status.code(),
            Some(i32::from(!success)),
            "{output:?}"
        );
        let report = parse_json_stdout(&output, "rabs telemetry");
        assert_eq!(report["command"], "rabs telemetry");
        assert_eq!(report["success"], success);
        report
    };

    let before = std::fs::read(worker.join("meta.sqlite")).unwrap();
    let empty = inspect(None, None, true);
    assert_eq!(empty["data"]["objects_total"], 0);
    let populated = inspect(Some(&state), None, true);
    assert_eq!(populated["data"]["objects_total"], 1);
    assert_eq!(populated["data"]["objects_logical_bytes"], payload.len());
    assert_eq!(populated["data"]["serving_authorization_evaluated"], false);
    assert_eq!(
        inspect(Some(&state), Some(&default), true)["data"],
        empty["data"]
    );

    let refusal = inspect(Some(&state), Some(&missing), false);
    assert!(refusal["data"].is_null());
    assert!(
        refusal["error"]["details"]
            .as_str()
            .unwrap()
            .contains(missing.to_str().unwrap())
    );
    assert!(
        !missing.exists(),
        "inspection must not initialize a missing store"
    );
    let native = home
        .path()
        .join(std::ffi::OsStr::from_bytes(b"absent-\xff"));
    inspect(Some(&native), None, false);
    assert!(!native.exists());
    assert_eq!(
        inspect(Some(&native), Some(&default), true)["data"],
        empty["data"]
    );
    assert_eq!(inspect(Some(&state), None, true)["data"], populated["data"]);
    assert_eq!(std::fs::read(worker.join("meta.sqlite")).unwrap(), before);
}

#[test]
fn r013_all_16_docs_native_guides_copy_parity_and_unsupported_commands_fail_closed() {
    let root = repo_root();

    // 1. Structural + section-local + schema-fingerprint verification of all 16 docs & 13 classes.
    assert_eq!(
        verify_required_documentation_set(registry_fingerprint()),
        Ok(())
    );

    // 2. Canonical workspace handbook and packaged rabs-protocol copy must be byte-identical.
    let workspace_handbook =
        std::fs::read_to_string(root.join("docs/rabs-incident-runbooks.md")).unwrap();
    let packaged_handbook =
        std::fs::read_to_string(root.join("rabs-protocol/rabs-incident-runbooks.md")).unwrap();
    assert_eq!(workspace_handbook, packaged_handbook);
    assert_eq!(workspace_handbook, COMPILED_RABS_HANDBOOK);

    // 3. Every companion path listed in the 16-document registry must resolve to an existing file.
    for doc in &REQUIRED_DOCUMENTATION_SET {
        let rel = doc
            .companion_path
            .split('#')
            .next()
            .expect("companion path");
        let full = root.join(rel);
        assert!(
            full.is_file(),
            "doc {:02} companion file missing: {}",
            doc.ordinal,
            full.display()
        );
        let text = std::fs::read_to_string(&full).unwrap();
        assert!(!text.trim().is_empty(), "empty doc: {}", full.display());
    }

    // 4. Native guide alignment: wire v13 matches live rabsd source, Nextest documented,
    //    no stale v12 references, and retired scripted launcher is not advertised as active.
    let live_wire = std::fs::read_to_string(
        root.join("rabsd/src/coord/canonical_local/remote_service/wire.rs"),
    )
    .unwrap();
    assert!(live_wire.contains("canonical-compile-remote-v13"));
    let canonical_cargo_doc =
        std::fs::read_to_string(root.join("docs/rabs-canonical-cargo.md")).unwrap();
    assert!(canonical_cargo_doc.contains("canonical-compile-remote-v13"));
    assert!(
        !canonical_cargo_doc.contains("canonical-compile-remote-v12"),
        "docs/rabs-canonical-cargo.md must not retain stale wire v12"
    );
    assert!(canonical_cargo_doc.contains("bin/cargo-nextest"));
    assert!(workspace_handbook.contains("canonical-compile-remote-v13"));
    assert!(workspace_handbook.contains("bin/cargo-nextest"));

    // 5. Unsupported legacy command names listed in the handbook MUST fail closed on real CLI dispatch.
    for unsupported in [
        &["inspect", "action", "00"][..],
        &["inspect", "object", "00"][..],
        &["inspect", "operation", "1"][..],
        &["inspect", "worker", "w1"][..],
        &["inspect", "cache"][..],
        &["why", "worker", "d1"][..],
        &["why", "slow", "b1"][..],
        &["why", "volatile"][..],
        &["why", "rebuild"][..],
        &["rabs", "status"][..],
        &["rabs", "shadow-report"][..],
        &["rabs", "benchmark", "replay"][..],
        &["rabs", "protocol", "compatibility"][..],
    ] {
        let out = run_rch(unsupported, &[]);
        assert!(
            !out.status.success(),
            "unsupported legacy command unexpectedly succeeded: {unsupported:?}"
        );
    }
}

#[test]
fn r013_executes_incident_commands_recovery_proof_faults_and_rollback_against_packaged_rch() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = TempDir::new().expect("isolated test tempdir");
    let cas_root = dir.path().join("cas");
    let state_dir = dir.path().join("rabs-state");
    let l2_root = dir.path().join("l2-cache");
    std::fs::create_dir_all(&cas_root).unwrap();
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&l2_root).unwrap();
    for private in [
        dir.path(),
        cas_root.as_path(),
        state_dir.as_path(),
        l2_root.as_path(),
    ] {
        std::fs::set_permissions(private, std::fs::Permissions::from_mode(0o700)).unwrap();
    }

    // Seed isolated schema-27 CAS store using production rabs-cas APIs:
    // - 2 verified 12-component actions (action_a published, action_b quarantined)
    // - 1 genuine raw CAS blob verified via StreamingObjectWriter + put_if_absent
    // - 1 open stale operation + 1 departed worker session for doctor & worker reconcile
    let descriptor_a = sample_descriptor(0x31);
    let descriptor_b = sample_descriptor(0x32);
    let key_a_digest = compute_action_key(&descriptor_a).final_key;
    let key_b_digest = compute_action_key(&descriptor_b).final_key;
    let key_a = digest_key(&key_a_digest);
    let key_b = digest_key(&key_b_digest);

    let payload_bytes = b"r013-authoritative-cas-blob-payload-v1\n";
    let blob_digest = compute_raw_content_id(payload_bytes);
    let blob_key = digest_key(&blob_digest);

    let blob_path_str: String = {
        let layout = BlobStoreLayout::open(&cas_root).expect("open blob store layout");
        let engine = RusqliteEngine::open(&cas_root.join("meta.sqlite")).expect("open sqlite");
        let mut store = SqlMetadataStore::open(engine).expect("open metadata store");

        let authority = AuthorityRow {
            digest: td(rabs_cas::publication::AUTHORITY_DIGEST_DOMAIN, 0xAA),
            cluster_id: "local".to_owned(),
            incarnation: 1,
            term: 1,
            acquired_seq: 1,
        };
        store.acquire_authority(&authority).expect("authority");

        // Record genuine raw blob on disk & metadata index.
        let mut cursor = Cursor::new(payload_bytes.as_slice());
        let outcome = put_if_absent(
            &layout,
            &mut store,
            &blob_digest,
            &mut cursor,
            PutLimits::default(),
            DurabilityPolicy::FULL,
        )
        .expect("put_if_absent raw blob");
        let stored_path = match outcome {
            PutOutcome::Stored { path } | PutOutcome::IdempotentDuplicate { path } => path,
        };

        // Record full 12-component provenance + action entries + publication for action_a.
        for (desc, key_d) in [
            (&descriptor_a, &key_a_digest),
            (&descriptor_b, &key_b_digest),
        ] {
            store
                .upsert_action_entry(&ActionEntryRow {
                    action_key: key_d.clone(),
                    key_epoch: desc.key_epoch,
                    projection_epoch: desc.projection_epoch,
                })
                .expect("upsert action");
            store
                .record_action_key_provenance(&authority.digest, desc, "rustc-dependency-compile")
                .expect("record 12-component provenance");
        }

        let manifest_a = td("rabs.object.sha256.v1", 0x51);
        let evidence_a = td("rabs.object.sha256.v1", 0x61);
        store.record_object(&manifest_a, 128).expect("manifest obj");
        store
            .record_manifest(&manifest_a, "artifact-bundle", 1)
            .expect("manifest row");
        store
            .create_generation(&authority.digest, 10, &key_a_digest)
            .expect("gen a");
        store
            .record_attempt(100, 10, "worker-alpha", 10)
            .expect("attempt a");
        let _ = store
            .commit_publication(
                &authority.digest,
                None,
                &PublicationRow {
                    action_key: key_a_digest.clone(),
                    descriptor_digest: td("rabs.descriptor.sha256.v1", 0x71),
                    manifest_digest: manifest_a,
                    evidence_digest: evidence_a,
                    winner_generation: 10,
                    winner_attempt: 100,
                    result_kind: ResultKindTag::Success,
                    pin_id: 1000,
                    pin_owner: "publication-root".to_owned(),
                    provisional_ancestors: Vec::new(),
                },
            )
            .expect("commit publication a");

        // Publish and quarantine action_b to exercise recorded-serving-blocker.
        let manifest_b = td("rabs.object.sha256.v1", 0x52);
        let evidence_b = td("rabs.object.sha256.v1", 0x62);
        store.record_object(&manifest_b, 128).expect("manifest b");
        store
            .record_manifest(&manifest_b, "artifact-bundle", 1)
            .expect("manifest b row");
        store
            .create_generation(&authority.digest, 11, &key_b_digest)
            .expect("gen b");
        store
            .record_attempt(101, 11, "worker-alpha", 11)
            .expect("attempt b");
        let _ = store
            .commit_publication(
                &authority.digest,
                None,
                &PublicationRow {
                    action_key: key_b_digest.clone(),
                    descriptor_digest: td("rabs.descriptor.sha256.v1", 0x72),
                    manifest_digest: manifest_b,
                    evidence_digest: evidence_b,
                    winner_generation: 11,
                    winner_attempt: 101,
                    result_kind: ResultKindTag::Success,
                    pin_id: 1001,
                    pin_owner: "publication-root".to_owned(),
                    provisional_ancestors: Vec::new(),
                },
            )
            .expect("commit publication b");
        store
            .add_quarantine(QuarantineScope::ActionEntry, &key_b, "divergence-rehearsal")
            .expect("quarantine action_b");

        // Seed stale operation (seq=1 vs high-water seq=5000) & departed worker session.
        store
            .create_operation(&authority.digest, 9001, "remote-compile", "running", 1)
            .expect("stale op");
        store
            .create_operation(
                &authority.digest,
                9002,
                "remote-compile",
                "completed",
                5_000,
            )
            .expect("high-water op");
        store
            .record_worker_session("worker-gone", 42, 10)
            .expect("departed worker session");

        stored_path
    };

    let cas_arg = cas_root.to_str().unwrap();
    let state_arg = state_dir.to_str().unwrap();
    let l2_arg = l2_root.to_str().unwrap();

    // =========================================================================
    // 1. `rch why {action, miss, refusal, fragmentation}`: human + JSON parity,
    //    absent evidence, serving blocker, and invalid reference refusal.
    // =========================================================================
    let why_a_json_out = run_rch(
        &["--json", "why", "action", &key_a, "--cas-root", cas_arg],
        &[],
    );
    assert!(why_a_json_out.status.success(), "{why_a_json_out:?}");
    let why_a_json = parse_json_stdout(&why_a_json_out, "why action published");
    assert_eq!(why_a_json["success"], true);
    assert_eq!(why_a_json["data"]["code"], "publication-recorded");
    assert_eq!(why_a_json["data"]["serving_authorization_evaluated"], false);
    let why_a_human = run_rch(&["why", "action", &key_a, "--cas-root", cas_arg], &[]);
    assert!(why_a_human.status.success());
    assert!(String::from_utf8_lossy(&why_a_human.stdout).contains("publication-recorded"));

    let why_b_out = run_rch(
        &["--json", "why", "action", &key_b, "--cas-root", cas_arg],
        &[],
    );
    assert!(why_b_out.status.success());
    let why_b = parse_json_stdout(&why_b_out, "why action quarantined");
    assert_eq!(why_b["data"]["code"], "recorded-serving-blocker");

    let absent_key = "00".repeat(32);
    let why_absent_out = run_rch(
        &[
            "--json",
            "why",
            "action",
            &absent_key,
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(why_absent_out.status.success());
    let why_absent = parse_json_stdout(&why_absent_out, "why action absent");
    assert_eq!(why_absent["data"]["code"], "no-recorded-action");

    // Invalid action key reference refuses cleanly without modifying store.
    let invalid_ref = run_rch(
        &[
            "--json",
            "why",
            "action",
            "not-a-valid-key",
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(!invalid_ref.status.success());

    // `rch why miss`: exact changed component + identical check.
    let miss_out = run_rch(
        &[
            "--json",
            "why",
            "miss",
            "--prior-key",
            &key_a,
            "--current-key",
            &key_b,
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(miss_out.status.success(), "{miss_out:?}");
    let miss_json = parse_json_stdout(&miss_out, "why miss");
    assert_eq!(miss_json["data"]["status"], "compared");
    assert_eq!(miss_json["data"]["comparison_basis"], "explicit-key-pair");
    assert_eq!(miss_json["data"]["lookup_decision_evaluated"], false);
    assert_eq!(miss_json["data"]["serving_authorization_evaluated"], false);
    assert_eq!(
        miss_json["data"]["comparison"]["causes"][0]["code"],
        "toolchain-changed"
    );
    let miss_human = run_rch(
        &[
            "why",
            "miss",
            "--prior-key",
            &key_a,
            "--current-key",
            &key_b,
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(miss_human.status.success());
    assert!(String::from_utf8_lossy(&miss_human.stdout).contains("toolchain-changed"));

    // `rch why refusal` (valid + invalid).
    let ref_out = run_rch(
        &["--json", "why", "refusal", "--outcome", "trust-refused"],
        &[],
    );
    assert!(ref_out.status.success());
    let ref_json = parse_json_stdout(&ref_out, "why refusal");
    assert_eq!(ref_json["success"], true);
    let ref_bad = run_rch(&["why", "refusal", "--outcome", "bogus-code"], &[]);
    assert!(!ref_bad.status.success());

    // `rch why fragmentation` (human + JSON).
    let frag_out = run_rch(
        &["--json", "why", "fragmentation", "--cas-root", cas_arg],
        &[],
    );
    assert!(frag_out.status.success(), "{frag_out:?}");
    let frag_json = parse_json_stdout(&frag_out, "why fragmentation");
    assert_eq!(frag_json["success"], true);
    let frag_human = run_rch(&["why", "fragmentation", "--cas-root", cas_arg], &[]);
    assert!(frag_human.status.success());

    // =========================================================================
    // 2. Object Corruption -> Verify -> Manual Restore Proof -> Release -> Return to Normal
    // =========================================================================
    let loc_before_out = run_rch(
        &["--json", "rabs", "locate", &blob_key, "--cas-root", cas_arg],
        &[],
    );
    assert!(loc_before_out.status.success(), "{loc_before_out:?}");
    let loc_before = parse_json_stdout(&loc_before_out, "locate healthy blob");
    assert_eq!(loc_before["data"]["replicas"][0]["verified_raw"], true);
    assert_eq!(loc_before["data"]["replicas"][0]["exists_on_disk"], true);

    // Corrupt the on-disk blob bytes and confirm read-only `locate` detects it without repairing.
    let physical_blob = if Path::new(&blob_path_str).is_absolute() {
        PathBuf::from(&blob_path_str)
    } else {
        cas_root.join(&blob_path_str)
    };
    std::fs::write(&physical_blob, b"CORRUPTED-BYTES-R013\n").unwrap();

    let loc_corrupt_out = run_rch(
        &["--json", "rabs", "locate", &blob_key, "--cas-root", cas_arg],
        &[],
    );
    assert!(loc_corrupt_out.status.success());
    let loc_corrupt = parse_json_stdout(&loc_corrupt_out, "locate corrupt blob");
    assert_eq!(loc_corrupt["data"]["replicas"][0]["verified_raw"], false);

    // Run offline `rch rabs verify` -> quarantines corrupt copy & writes offline-maintenance receipt.
    let verify_out = run_rch(&["--json", "rabs", "verify", "--cas-root", cas_arg], &[]);
    assert!(verify_out.status.success(), "{verify_out:?}");
    let verify_json = parse_json_stdout(&verify_out, "rabs verify");
    assert_eq!(verify_json["success"], true);

    let qlist_corrupt_out = run_rch(
        &[
            "--json",
            "rabs",
            "quarantine",
            "list",
            "--scope",
            "location",
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(qlist_corrupt_out.status.success());
    let qlist_corrupt = parse_json_stdout(&qlist_corrupt_out, "quarantine list after corrupt");
    assert!(
        qlist_corrupt["data"]["count"].as_u64().unwrap_or(0) >= 1,
        "expected location quarantine after verify: {qlist_corrupt}"
    );
    let held_subject = qlist_corrupt["data"]["entries"][0]["subject"]
        .as_str()
        .expect("quarantined location subject")
        .to_owned();

    let qinspect_out = run_rch(
        &[
            "--json",
            "rabs",
            "quarantine",
            "inspect",
            "location",
            &held_subject,
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(qinspect_out.status.success());
    let qinspect = parse_json_stdout(&qinspect_out, "quarantine inspect");
    assert_eq!(qinspect["data"]["quarantined"], true);

    // Release with an INVALID receipt ID MUST refuse fail-closed!
    let bad_release = run_rch(
        &[
            "--json",
            "rabs",
            "quarantine",
            "release",
            "location",
            &held_subject,
            "--receipt-id",
            "invalid-repair-receipt-id",
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(
        !bad_release.status.success(),
        "release with bogus receipt ID must refuse fail-closed"
    );

    // Manual recovery: restore trusted original bytes -> verify -> obtain repair_receipt_id -> release!
    std::fs::write(&physical_blob, payload_bytes).unwrap();
    let qverify_out = run_rch(
        &[
            "--json",
            "rabs",
            "quarantine",
            "verify",
            "location",
            &held_subject,
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(qverify_out.status.success(), "{qverify_out:?}");
    let qverify = parse_json_stdout(&qverify_out, "quarantine verify restored");
    let repair_receipt_id = qverify["data"]["repair_receipt_id"]
        .as_str()
        .expect("repair_receipt_id")
        .to_owned();
    assert!(!repair_receipt_id.is_empty());

    let qrelease_out = run_rch(
        &[
            "--json",
            "rabs",
            "quarantine",
            "release",
            "location",
            &held_subject,
            "--receipt-id",
            &repair_receipt_id,
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(qrelease_out.status.success(), "{qrelease_out:?}");
    let qrelease = parse_json_stdout(&qrelease_out, "quarantine release");
    assert_eq!(qrelease["data"]["released"], true);

    // Verify RETURN TO NORMAL: location hold cleared and `locate` proves verified_raw == true!
    let qlist_restored_out = run_rch(
        &[
            "--json",
            "rabs",
            "quarantine",
            "list",
            "--scope",
            "location",
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(qlist_restored_out.status.success());
    let qlist_restored = parse_json_stdout(&qlist_restored_out, "quarantine list restored");
    assert_eq!(qlist_restored["data"]["count"], 0);

    let loc_restored_out = run_rch(
        &["--json", "rabs", "locate", &blob_key, "--cas-root", cas_arg],
        &[],
    );
    assert!(loc_restored_out.status.success());
    let loc_restored = parse_json_stdout(&loc_restored_out, "locate restored blob");
    assert_eq!(loc_restored["data"]["replicas"][0]["verified_raw"], true);

    // =========================================================================
    // 3. Stale Operation Doctor (read-only), Worker Reconcile (offline), GC,
    //    Inventory, Telemetry, and Release Verdict
    // =========================================================================
    let doctor_out = run_rch(
        &[
            "--json",
            "rabs",
            "doctor",
            "--cas-root",
            cas_arg,
            "--min-seq-lag",
            "100",
        ],
        &[],
    );
    assert!(doctor_out.status.success(), "{doctor_out:?}");
    let doctor_json = parse_json_stdout(&doctor_out, "rabs doctor");
    assert_eq!(doctor_json["success"], true);
    let doctor_human = run_rch(
        &[
            "rabs",
            "doctor",
            "--cas-root",
            cas_arg,
            "--min-seq-lag",
            "100",
        ],
        &[],
    );
    assert!(doctor_human.status.success());

    let rec_out = run_rch(
        &[
            "--json",
            "rabs",
            "worker",
            "reconcile",
            "worker-gone",
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(rec_out.status.success(), "{rec_out:?}");
    let rec_json = parse_json_stdout(&rec_out, "worker reconcile");
    assert_eq!(rec_json["success"], true);
    assert_eq!(rec_json["data"]["worker"], "worker-gone");
    assert_eq!(rec_json["data"]["sessions_ended"], 1);
    assert!(
        rec_json["data"]["stale_operations"]
            .as_array()
            .is_some_and(|ops| !ops.is_empty()),
        "reconcile must surface stale operation proposal without auto-applying: {rec_json}"
    );

    let gc_plan_out = run_rch(
        &["--json", "rabs", "gc", "plan", "--cas-root", cas_arg],
        &[],
    );
    assert!(gc_plan_out.status.success(), "{gc_plan_out:?}");
    let gc_hist0_out = run_rch(
        &["--json", "rabs", "gc", "history", "--cas-root", cas_arg],
        &[],
    );
    assert!(gc_hist0_out.status.success());
    assert_eq!(
        parse_json_stdout(&gc_hist0_out, "gc history before run")["data"]["count"],
        0,
        "read-only gc plan must leave history untouched"
    );
    let gc_run_out = run_rch(
        &[
            "--json",
            "rabs",
            "gc",
            "run",
            "--budget",
            "0",
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(gc_run_out.status.success(), "{gc_run_out:?}");
    let gc_hist1_out = run_rch(
        &["--json", "rabs", "gc", "history", "--cas-root", cas_arg],
        &[],
    );
    assert_eq!(
        parse_json_stdout(&gc_hist1_out, "gc history after run")["data"]["count"],
        1
    );

    let inv_out = run_rch(
        &[
            "--json",
            "rabs",
            "inventory",
            "--cas-root",
            cas_arg,
            "--l2-root",
            l2_arg,
            "--allow-namespace",
            "r013-ns",
        ],
        &[],
    );
    assert!(inv_out.status.success(), "{inv_out:?}");
    assert_eq!(parse_json_stdout(&inv_out, "inventory")["success"], true);

    let tel_out = run_rch(&["--json", "rabs", "telemetry", "--cas-root", cas_arg], &[]);
    assert!(tel_out.status.success(), "{tel_out:?}");
    assert_eq!(parse_json_stdout(&tel_out, "telemetry")["success"], true);

    let rv_before = run_rch(
        &[
            "--json",
            "rabs",
            "release-verdict",
            "show",
            "--build",
            "r013-build",
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(rv_before.status.success());
    assert_eq!(
        parse_json_stdout(&rv_before, "release-verdict absent")["data"]["standing"],
        "absent"
    );
    let rv_record = run_rch(
        &[
            "--json",
            "rabs",
            "release-verdict",
            "record",
            "--build",
            "r013-build",
            "--corpus",
            "r013-rehearsal",
            "--replayed",
            "12",
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(rv_record.status.success(), "{rv_record:?}");
    let rv_after = run_rch(
        &[
            "--json",
            "rabs",
            "release-verdict",
            "show",
            "--build",
            "r013-build",
            "--cas-root",
            cas_arg,
        ],
        &[],
    );
    assert!(rv_after.status.success());
    assert_eq!(
        parse_json_stdout(&rv_after, "release-verdict authorized")["data"]["standing"],
        "authorized"
    );

    // Confirm durable offline-maintenance receipts recorded actor metadata in meta.sqlite.
    {
        let engine = RusqliteEngine::open(&cas_root.join("meta.sqlite")).unwrap();
        let mut store = SqlMetadataStore::open(engine).unwrap();
        let receipts = store
            .query(
                "SELECT subject, reason FROM decision_receipts WHERE kind='offline-maintenance'",
                &[],
            )
            .expect("query offline-maintenance receipts");
        assert!(
            receipts.len() >= 4,
            "expected durable offline-maintenance receipts for verify, quarantine, reconcile, gc, verdict; got {}",
            receipts.len()
        );
    }

    // =========================================================================
    // 4. Inaccessible Storage Refusal (root-safe ENOTDIR + nonexistent CAS root)
    // =========================================================================
    let missing_cas = dir.path().join("does-not-exist-cas");
    let file_as_cas = dir.path().join("not-a-dir-cas");
    std::fs::write(&file_as_cas, b"regular-file").unwrap();
    for bad_root in [&missing_cas, &file_as_cas] {
        let bad_arg = bad_root.to_str().unwrap();
        for cmd_args in [
            &["--json", "why", "action", &key_a, "--cas-root", bad_arg][..],
            &["--json", "rabs", "doctor", "--cas-root", bad_arg][..],
            &["--json", "rabs", "telemetry", "--cas-root", bad_arg][..],
            &["--json", "rabs", "gc", "plan", "--cas-root", bad_arg][..],
            &["--json", "rabs", "verify", "--cas-root", bad_arg][..],
        ] {
            let out = run_rch(cmd_args, &[]);
            assert!(
                !out.status.success(),
                "inaccessible storage {bad_arg} must refuse for {cmd_args:?}"
            );
        }
    }
    assert!(
        !missing_cas.exists(),
        "read-only / failing commands must never create missing CAS directory"
    );

    // =========================================================================
    // 5. Incompatible Worker & Stale Daemon (`rch doctor --fleet`)
    // =========================================================================
    let healthy_coord = EphemeralPeer::start(FleetPeerMode::Healthy {
        build_identity: "coord-r013".to_owned(),
    });
    let healthy_worker = EphemeralPeer::start(FleetPeerMode::Healthy {
        build_identity: "worker-r013".to_owned(),
    });
    let skewed_worker = EphemeralPeer::start(FleetPeerMode::SkewedProtocol {
        coordinator_range: "ATP 1..=1 / RABS 1..=1".to_owned(),
        peer_range: "ATP 0..=0 / RABS 0..=0".to_owned(),
    });
    let stale_daemon = EphemeralPeer::start(FleetPeerMode::StaleLegacyNoCompat);

    let healthy_manifest = dir.path().join("fleet-healthy.json");
    std::fs::write(
        &healthy_manifest,
        serde_json::to_vec(&json!({
            "coordinator": {"name": "coord-1", "role": "coordinator", "tcp_addr": healthy_coord.addr.to_string()},
            "peers": [{"name": "worker-ok", "role": "worker", "tcp_addr": healthy_worker.addr.to_string()}]
        }))
        .unwrap(),
    )
    .unwrap();
    let ok_fleet = run_rch(
        &[
            "--json",
            "doctor",
            "--fleet",
            "--fleet-manifest",
            healthy_manifest.to_str().unwrap(),
            "--fleet-timeout-ms",
            "2000",
        ],
        &[],
    );
    assert_eq!(ok_fleet.status.code(), Some(0), "{ok_fleet:?}");
    let ok_fleet_json = parse_json_stdout(&ok_fleet, "healthy fleet doctor");
    assert_eq!(ok_fleet_json["data"]["verdict"], "healthy");
    assert_eq!(ok_fleet_json["data"]["healthy"], true);

    let skewed_manifest = dir.path().join("fleet-skewed.json");
    std::fs::write(
        &skewed_manifest,
        serde_json::to_vec(&json!({
            "coordinator": {"name": "coord-1", "role": "coordinator", "tcp_addr": healthy_coord.addr.to_string()},
            "peers": [{"name": "worker-skew", "role": "worker", "tcp_addr": skewed_worker.addr.to_string()}]
        }))
        .unwrap(),
    )
    .unwrap();
    let skew_fleet = run_rch(
        &[
            "--json",
            "doctor",
            "--fleet",
            "--fleet-manifest",
            skewed_manifest.to_str().unwrap(),
            "--fleet-timeout-ms",
            "2000",
        ],
        &[],
    );
    assert_eq!(skew_fleet.status.code(), Some(2), "{skew_fleet:?}");
    let skew_human = run_rch(
        &[
            "doctor",
            "--fleet",
            "--fleet-manifest",
            skewed_manifest.to_str().unwrap(),
            "--fleet-timeout-ms",
            "2000",
        ],
        &[],
    );
    assert_eq!(skew_human.status.code(), Some(2));
    assert!(
        !String::from_utf8_lossy(&skew_human.stdout)
            .trim()
            .is_empty()
    );

    let stale_manifest = dir.path().join("fleet-stale.json");
    std::fs::write(
        &stale_manifest,
        serde_json::to_vec(&json!({
            "coordinator": {"name": "coord-1", "role": "coordinator", "tcp_addr": healthy_coord.addr.to_string()},
            "peers": [{"name": "edge-stale", "role": "edge", "tcp_addr": stale_daemon.addr.to_string()}]
        }))
        .unwrap(),
    )
    .unwrap();
    let stale_fleet = run_rch(
        &[
            "--json",
            "doctor",
            "--fleet",
            "--fleet-manifest",
            stale_manifest.to_str().unwrap(),
            "--fleet-timeout-ms",
            "2000",
        ],
        &[],
    );
    assert!(
        !stale_fleet.status.success(),
        "stale legacy daemon without compat-info must never report compatible"
    );

    // =========================================================================
    // 6. Rollout Mode, Canary Cohort, Refused Undrained Rollback, and
    //    One-Command Rollback Return to Normal (exact revision tracking)
    // =========================================================================
    let m0 = run_rch(
        &["--json", "rabs", "mode", "show", "--state-dir", state_arg],
        &[],
    );
    assert!(m0.status.success(), "{m0:?}");
    let m0_json = parse_json_stdout(&m0, "mode show unconfigured default");
    assert_eq!(m0_json["data"]["configured"], false);
    assert_eq!(m0_json["data"]["revision"], 1);

    let c1 = run_rch(
        &[
            "--json",
            "rabs",
            "canary",
            "configure",
            "--coordinator",
            "1",
            "--worker",
            "7",
            "--min-samples",
            "3",
            "--state-dir",
            state_arg,
        ],
        &[],
    );
    assert!(c1.status.success(), "{c1:?}");
    assert_eq!(
        parse_json_stdout(&c1, "canary configure rev2")["data"]["revision"],
        2
    );

    let m2 = run_rch(
        &[
            "--json",
            "rabs",
            "mode",
            "set",
            "serve-dependencies",
            "--scope",
            "repo:cohort-a",
            "--operation-id",
            "r013-op-2",
            "--state-dir",
            state_arg,
        ],
        &[],
    );
    assert!(m2.status.success(), "{m2:?}");
    assert_eq!(
        parse_json_stdout(&m2, "mode set rev3")["data"]["revision"],
        3
    );

    let r2 = run_rch(
        &[
            "--json",
            "rabs",
            "mode",
            "resolve",
            "--repo",
            "cohort-a",
            "--action-class",
            "rustc-dependency-compile",
            "--state-dir",
            state_arg,
        ],
        &[],
    );
    assert!(r2.status.success(), "{r2:?}");
    assert_eq!(
        parse_json_stdout(&r2, "mode resolve cohort-a")["data"]["effective_mode"],
        "serve-dependencies"
    );

    // Undrained in-flight work MUST refuse rollback fail-closed without mutating revision!
    let rb_refused = run_rch(
        &[
            "--json",
            "rabs",
            "rollback",
            "--reason",
            "undrained rehearsal",
            "--remaining-in-flight",
            "2",
            "--state-dir",
            state_arg,
        ],
        &[],
    );
    assert!(
        !rb_refused.status.success(),
        "rollback with remaining in-flight actions must fail closed"
    );
    let m_after_refusal = run_rch(
        &["--json", "rabs", "mode", "show", "--state-dir", state_arg],
        &[],
    );
    assert_eq!(
        parse_json_stdout(&m_after_refusal, "rev unchanged after refused rollback")["data"]["revision"],
        3
    );

    // Confirmed drain -> one-command rollback succeeds and returns cohort-a to `off`!
    let rb_ok = run_rch(
        &[
            "--json",
            "rabs",
            "rollback",
            "--reason",
            "r013 rollback rehearsal",
            "--drained-in-flight",
            "2",
            "--operation-id",
            "r013-rb-1",
            "--state-dir",
            state_arg,
        ],
        &[],
    );
    assert!(rb_ok.status.success(), "{rb_ok:?}");
    let rb_json = parse_json_stdout(&rb_ok, "rollback ok");
    assert_eq!(rb_json["success"], true);
    assert_eq!(rb_json["data"]["revision"], 4);

    let r_after = run_rch(
        &[
            "--json",
            "rabs",
            "mode",
            "resolve",
            "--repo",
            "cohort-a",
            "--action-class",
            "rustc-dependency-compile",
            "--state-dir",
            state_arg,
        ],
        &[],
    );
    assert!(r_after.status.success());
    assert_eq!(
        parse_json_stdout(&r_after, "mode resolve post-rollback")["data"]["effective_mode"],
        "off"
    );
}
