//! Local-only preparation of one root or an explicit multi-repository closure.
//!
//! source_roots maps stable workspace directory names to {path, files}. Relative
//! host paths resolve against --worker-prepare's source root; absolute paths are
//! explicit access to another checkout. All roots are captured in ONE paired
//! closure scan. Host paths are consumed locally and never enter request.json.
//! Manual modes select explicit files. cargo_source resolves a locked local Cargo
//! graph from a retained anchor through the bounded planner below. None of these
//! modes authorizes an action-cache hit.

mod cargo;

use super::control::PreparationControl;
use super::{
    MAX_SOURCE_ROOTS, PreparationContext, SourceUpload, invalid, manifest_value, require,
    valid_closure_root,
};
use rabs_sandbox::snapshot_capture::{
    CaptureError, MemberDisposition, capture_sealed_source_cancellable, member_disposition,
};
use rabs_sandbox::source_transfer::{
    MAX_SOURCE_BYTES, MAX_SOURCE_FILES, SourceFile, SourceManifest,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Debug)]
pub(super) struct SourcePreparation {
    roots: Vec<(String, PathBuf)>,
    selections: Vec<(String, Vec<String>)>,
    closure: bool,
    cargo: Option<cargo::CargoSource>,
    stdin_file: Option<String>,
}

fn selected_files(value: &Value) -> io::Result<Vec<String>> {
    let files = value
        .as_array()
        .filter(|files| !files.is_empty() && files.len() <= MAX_SOURCE_FILES)
        .ok_or_else(|| invalid("selected source files must be a nonempty bounded array"))?;
    files
        .iter()
        .map(|file| {
            file.as_str()
                .map(str::to_owned)
                .ok_or_else(|| invalid("selected source files must be relative path strings"))
        })
        .collect()
}

fn local_root(base: &Path, value: &Value) -> io::Result<PathBuf> {
    let path = value
        .as_str()
        .filter(|path| !path.is_empty() && path.len() <= 4096)
        .ok_or_else(|| invalid("source root path must be a bounded nonempty string"))?;
    if path == "." {
        return Ok(base.to_path_buf());
    }
    require(
        !path.contains(['\\', ':'])
            && !path.chars().any(char::is_control)
            && path
                .strip_prefix('/')
                .unwrap_or(path)
                .split('/')
                .all(|part| !part.is_empty() && !matches!(part, "." | "..")),
        "source root path must be unambiguous without traversal",
    )?;
    Ok(base.join(path))
}

impl SourcePreparation {
    pub(super) fn parse(
        base: &Path,
        specification: &Value,
        context: PreparationContext,
    ) -> io::Result<Self> {
        require(base.is_absolute(), "source root must be absolute")?;
        require(
            specification.is_object(),
            "source preparation requires an object",
        )?;
        require(
            specification["kind"] == "canonical-exec"
                && specification["request_id"].as_u64().is_some(),
            "source preparation requires canonical-exec and an unsigned request_id",
        )?;
        require(
            specification.get("source_manifest").is_none()
                && specification.get("workspace_backing").is_none()
                && specification.get("toolchain_transfer").is_none(),
            "preparation cannot replace an existing manifest, workspace backing or toolchain transfer",
        )?;
        require(
            serde_json::to_vec(specification)?.len() <= super::MAX_FRAME_BYTES,
            "source preparation specification exceeds the request bound",
        )?;

        if context == PreparationContext::RemoteRequest {
            // Local canonical settings have a different request shape and are
            // admitted by their typed Profile before reaching this preparer.
            // Worker requests must carry their exact nextest execution contract.
            rabs_sandbox::cargo_artifacts::nextest::fresh_execution_slots(specification)?;
            rabs_sandbox::cargo_artifacts::test_threads::requested(specification)?;
        }

        let mut roots = Vec::new();
        let mut selections = Vec::new();
        let stdin_file =
            rabs_sandbox::captured_stdin::selected_path(specification)?.map(str::to_owned);
        let cargo = specification
            .get("cargo_source")
            .map(|value| cargo::CargoSource::parse_request(value, specification, context))
            .transpose()?;
        let closure = specification.get("source_roots").is_some();
        if let Some(cargo) = &cargo {
            require(
                !closure && specification.get("source_files").is_none(),
                "cargo_source, source_roots and source_files are mutually exclusive",
            )?;
            if cargo.cargo_home_projection().is_some() {
                require(
                    specification.get("cargo_home").is_none()
                        && specification.get("dependency_context").is_none(),
                    "automatic registry capture cannot replace an explicit Cargo home or dependency context",
                )?;
                cargo.validate_cache_boundary(base)?;
            }
            roots.push(("workspace".to_owned(), base.to_path_buf()));
            selections.push(("workspace".to_owned(), vec![cargo.manifest().to_owned()]));
            if let Some(path) = &stdin_file
                && path != cargo.manifest()
            {
                selections[0].1.push(path.clone());
            }
        } else if closure {
            require(
                specification.get("source_files").is_none(),
                "source_roots and source_files are mutually exclusive",
            )?;
            let declared = specification["source_roots"]
                .as_object()
                .filter(|roots| !roots.is_empty() && roots.len() <= MAX_SOURCE_ROOTS)
                .ok_or_else(|| invalid("source_roots must be a nonempty bounded object"))?;
            let mut names = BTreeSet::new();
            let mut count = 0_usize;
            for (name, entry) in declared {
                require(
                    valid_closure_root(name) && names.insert(name.to_ascii_lowercase()),
                    "unsafe, hidden or case-colliding source root name",
                )?;
                require(
                    entry.as_object().is_some_and(|fields| fields.len() == 2),
                    "source root requires exactly path and files",
                )?;
                let root = local_root(base, &entry["path"])?;
                let files = selected_files(&entry["files"])?;
                count = count
                    .checked_add(files.len())
                    .filter(|count| *count <= MAX_SOURCE_FILES)
                    .ok_or_else(|| invalid("source closure exceeds aggregate file count"))?;
                roots.push((name.clone(), root));
                selections.push((name.clone(), files));
            }
        } else {
            roots.push(("workspace".to_owned(), base.to_path_buf()));
            selections.push((
                "workspace".to_owned(),
                selected_files(&specification["source_files"])?,
            ));
        }

        // Validate the full destination namespace and all command fields before
        // opening any checkout. Empty-content descriptors are LOCAL preflight
        // probes only, never persisted, transmitted or used as source evidence.
        let mut probe_files = Vec::new();
        for (name, files) in &selections {
            for relative in files {
                for path in std::iter::once(relative.as_str())
                    .chain(relative.match_indices('/').map(|(end, _)| &relative[..end]))
                {
                    require(
                        member_disposition(path, false) == MemberDisposition::Include,
                        "selected source path is excluded by capture policy",
                    )?;
                }
                let path = if closure {
                    format!("{name}/{relative}")
                } else {
                    relative.clone()
                };
                require(
                    member_disposition(&path, false) == MemberDisposition::Include,
                    "projected source path is excluded by capture policy",
                )?;
                probe_files.push(SourceFile {
                    path,
                    len: 0,
                    sha256: Sha256::digest([]).into(),
                    executable: false,
                });
            }
        }
        let probe_manifest = SourceManifest::new(probe_files)?;
        let mut probe_request = specification.clone();
        let fields = probe_request
            .as_object_mut()
            .ok_or_else(|| invalid("source preparation object"))?;
        fields.remove("source_files");
        fields.remove("source_roots");
        fields.remove("cargo_source");
        fields.remove("toolchain_source");
        if specification.get("toolchain_source").is_some() {
            // Capture will replace this local preflight-only path with the
            // retained dataset identity and explicit transfer selection. No
            // fabricated toolchain digest enters a saved or transmitted request.
            fields.insert(
                "toolchain_backing".to_owned(),
                Value::String("local-preparation".into()),
            );
        }
        fields.insert(
            "source_manifest".to_owned(),
            manifest_value(&probe_manifest),
        );
        super::validate_request(&probe_request)?;
        Ok(Self {
            roots,
            selections,
            closure,
            cargo,
            stdin_file,
        })
    }

    pub(super) fn root_count(&self) -> usize {
        self.roots.len()
    }

    pub(super) fn cargo_home_projection(&self) -> Option<Value> {
        self.cargo
            .as_ref()
            .and_then(cargo::CargoSource::cargo_home_projection)
    }

    pub(super) fn requires_selected_toolchain(&self) -> bool {
        self.cargo
            .as_ref()
            .is_some_and(cargo::CargoSource::requires_selected_toolchain)
    }

    pub(super) fn capture_controlled(
        &self,
        planning_toolchain: Option<&Path>,
        control: &PreparationControl<'_>,
    ) -> io::Result<SourceUpload> {
        control.checkpoint()?;
        // Never capture roots independently and merge them afterward. The scanner
        // compares a complete first closure pass with a complete second pass and
        // retries the ENTIRE closure on mutation. Its byte budget is global.
        let image = Arc::new(
            capture_sealed_source_cancellable(&self.roots, false, 2, MAX_SOURCE_BYTES, || {
                control.is_cancelled()
            })
            .map_err(|error| capture_error("source closure capture refused", error))?,
        );
        control.checkpoint()?;
        if let Some(path) = &self.stdin_file {
            let (root, relative) = if self.closure {
                path.split_once('/')
                    .ok_or_else(|| invalid("captured stdin closure member lacks its root"))?
            } else {
                ("workspace", path.as_str())
            };
            let bytes = image
                .file_bytes(root, relative)
                .ok_or_else(|| invalid("captured stdin is not an ordinary captured source file"))?;
            require(
                bytes.len() as u64 <= rabs_sandbox::captured_stdin::MAX_CAPTURED_STDIN_BYTES,
                "captured worker stdin exceeds the 16 MiB byte bound",
            )?;
        }
        if let Some(cargo) = &self.cargo {
            let (image, mut files) =
                cargo.prepare_controlled(image, planning_toolchain, control)?;
            // Runtime input comes from the same coherent snapshot as Cargo's
            // selected sources, including an otherwise unselected member.
            // The snapshot upload constructor verifies ordinary membership,
            // content identity and the aggregate source byte/file bounds.
            if let Some(path) = &self.stdin_file
                && !files.contains(path)
            {
                files.push(path.clone());
            }
            SourceUpload::from_snapshot_controlled(image, "workspace", &files, control)
        } else if self.closure {
            SourceUpload::from_snapshot_closure_controlled(image, &self.selections, control)
        } else {
            let (root, files) = self
                .selections
                .first()
                .ok_or_else(|| invalid("source preparation has no selection"))?;
            SourceUpload::from_snapshot_controlled(image, root, files, control)
        }
    }
}

fn capture_error(context: &str, error: CaptureError) -> io::Error {
    if matches!(error, CaptureError::Cancelled) {
        PreparationControl::cancelled()
    } else {
        invalid(&format!("{context}: {error:?}"))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::coord::source_delivery::{prepare_source_bundle, request_manifest};
    use rabs_sandbox::snapshot_capture::capture_sealed_source;
    use serde_json::json;
    use std::fs;

    #[test]
    fn nextest_worker_preparation_admits_runtime_bound_before_opening_source() {
        use rabs_sandbox::cargo_artifacts::nextest::{NextestTree, PROGRAM};
        use rabs_sandbox::cargo_check::CompilationSelection;

        let base = Path::new("/unopened/nextest-source");
        for no_run in [false, true] {
            let contract = NextestTree::new(
                "Cargo.toml".into(),
                CompilationSelection {
                    no_run,
                    ..Default::default()
                },
                2,
            )
            .unwrap();
            let request = json!({
                "kind":"canonical-exec", "request_id":71, "program":PROGRAM,
                "args":contract.arguments().unwrap(), "jobserver_grant":2,
                "toolchain_backing":"/tc", "source_files":["Cargo.toml"],
                "command_context":{"version":"env-cwd-v1", "cwd":"/__rabs/workspace",
                    "env":{"CARGO":"/__rabs/toolchain/bin/cargo",
                        "RUSTC":"/__rabs/toolchain/bin/rustc", "CARGO_INCREMENTAL":"0"}},
                "artifacts":{"unit":"cargo", "files":[], "tree":"tree-files-v1",
                    "cargo":contract},
            });
            let result =
                SourcePreparation::parse(base, &request, PreparationContext::RemoteRequest);
            if no_run {
                result.unwrap();
            } else {
                let error = result.unwrap_err();
                assert!(error.to_string().contains("test-threads"), "{error}");
            }
        }
    }

    #[test]
    fn explicit_test_controls_are_admitted_before_source_preparation() {
        let base = Path::new("/unopened/test-source");
        for command in ["test", "bench"] {
            let mut request = json!({
                "kind":"canonical-exec", "request_id":71,
                "program":"/__rabs/toolchain/bin/cargo",
                "args":[command, "--message-format=json", "--target-dir=/__rabs/out/cargo",
                    "--", "--test-threads=0"],
                "jobserver_grant":2, "toolchain_backing":"/tc",
                "source_files":["Cargo.toml"],
                "artifacts":{"unit":"cargo", "files":[], "tree":"tree-files-v1",
                    "cargo":format!("cargo-{command}-json-v1")},
            });
            let error = SourcePreparation::parse(base, &request, PreparationContext::RemoteRequest)
                .unwrap_err();
            assert!(error.to_string().contains("concurrency"), "{error}");
            request["args"][4] = json!("--test-threads=8");
            SourcePreparation::parse(base, &request, PreparationContext::RemoteRequest).unwrap();
            request["args"]
                .as_array_mut()
                .unwrap()
                .insert(1, json!("--no-run"));
            request["args"][5] = json!("--test-threads=0");
            request["artifacts"]["cargo"] =
                json!(rabs_sandbox::cargo_artifacts::CARGO_ARTIFACTS_VERSION);
            // Compile-only commands have no harness to receive the tail. The
            // thread parser ignores it, but the artifact contract rejects it.
            assert!(
                rabs_sandbox::cargo_artifacts::test_threads::requested(&request)
                    .unwrap()
                    .is_none()
            );
            let error = SourcePreparation::parse(base, &request, PreparationContext::RemoteRequest)
                .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("does not compile the selected targets"),
                "{error}"
            );
            request["args"].as_array_mut().unwrap().truncate(4);
            SourcePreparation::parse(base, &request, PreparationContext::RemoteRequest).unwrap();
        }
    }

    fn specification(dep: &Path) -> Value {
        json!({"kind":"canonical-exec", "request_id":71, "program":"cargo",
            "args":["build", "--locked", "--offline"], "toolchain_backing":"/tc",
            "command_context":{"version":"env-cwd-v1", "cwd":"/__rabs/workspace/app",
                "env":{"CARGO_TARGET_DIR":"/__rabs/out/build", "BUILD_LABEL":"exact\n雪"}},
            "source_roots":{
                "app":{"path":".", "files":["Cargo.toml", "src/lib.rs"]},
                "dep":{"path":dep, "files":["Cargo.toml", "src/lib.rs"]}},
            "extension":{"keep":"exactly"}})
    }

    fn checkouts(app: &Path, dep: &Path) {
        for root in [app, dep] {
            fs::create_dir(root.join("src")).unwrap();
            fs::write(root.join("src/lib.rs"), b"pub fn answer() -> u32 { 42 }\n").unwrap();
            fs::write(root.join("not-selected.private"), b"never uploaded").unwrap();
        }
        fs::write(
            app.join("Cargo.toml"),
            b"[dependencies]\ndep = { path = \"../dep\" }\n",
        )
        .unwrap();
        fs::write(
            dep.join("Cargo.toml"),
            b"[package]\nname = \"dep\"\nversion = \"0.1.0\"\n",
        )
        .unwrap();
    }

    #[test]
    fn closure_preparation_preserves_paths_fields_and_replay_without_original_checkouts() {
        let app = tempfile::tempdir().unwrap();
        let dep = tempfile::tempdir().unwrap();
        checkouts(app.path(), dep.path());
        let spec = specification(dep.path());
        let original = spec.clone();
        let owner = tempfile::tempdir().unwrap();
        let bundle = owner.path().join("bundle");
        let prepared = prepare_source_bundle(app.path(), &spec, &bundle).unwrap();
        assert_eq!(spec, original);
        assert_eq!(prepared["source_roots"], 2);
        assert_eq!(prepared["source_files"], 4);
        assert_eq!(prepared["executed"], false);
        assert_eq!(prepared["publication_authorized"], false);
        let bytes = fs::read(bundle.join("request.json")).unwrap();
        let request: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(request.get("source_roots").is_none());
        assert!(request.get("source_files").is_none());
        assert!(!request.to_string().contains(dep.path().to_str().unwrap()));
        assert_eq!(request["command_context"], spec["command_context"]);
        let mut actual = request.clone();
        actual.as_object_mut().unwrap().remove("source_manifest");
        let mut expected = spec;
        expected.as_object_mut().unwrap().remove("source_roots");
        assert_eq!(actual, expected);
        let source = bundle.join("source");
        assert_eq!(
            fs::read(source.join("app/Cargo.toml")).unwrap(),
            fs::read(app.path().join("Cargo.toml")).unwrap()
        );
        for name in ["app", "dep"] {
            assert!(!source.join(name).join("not-selected.private").exists());
        }
        fs::rename(app.path().join("src"), app.path().join("old-src")).unwrap();
        fs::rename(dep.path().join("src"), dep.path().join("old-src")).unwrap();
        let image = Arc::new(
            capture_sealed_source(&[("workspace".into(), source)], false, 2, 200_000).unwrap(),
        );
        let upload = SourceUpload::for_request(image, "workspace", &request).unwrap();
        assert_eq!(upload.wire_manifest(), request["source_manifest"]);
        assert_eq!(
            request_manifest(&request).unwrap().unwrap().files().len(),
            4
        );
    }

    #[test]
    fn declaration_validation_precedes_filesystem_access() {
        let base = Path::new("/definitely-not-present-rabs-source");
        let good = specification(Path::new("/also-not-present-rabs-dep"));
        let mut bad = Vec::new();
        for (field, value) in [
            ("source_roots", Value::Null),
            ("source_roots", json!([])),
            ("source_roots", json!({})),
            ("source_files", json!(["lib.rs"])),
            ("workspace_backing", json!("/ws")),
            ("source_manifest", Value::Null),
        ] {
            let mut spec = good.clone();
            spec[field] = value;
            bad.push(spec);
        }
        for (field, value) in [
            ("path", json!("../escape")),
            ("path", json!("x//y")),
            ("path", json!("/tmp/../other")),
            ("path", json!("/")),
            ("path", json!(false)),
            ("files", json!([])),
            ("files", json!(["../escape"])),
            ("files", json!(["src/lib.rs", "src/lib.rs"])),
            ("files", json!(["src", "src/lib.rs"])),
            ("files", json!(["target/a"])),
            ("files", json!([".git/config"])),
            ("extra", json!(true)),
        ] {
            let mut spec = good.clone();
            spec["source_roots"]["dep"][field] = value;
            bad.push(spec);
        }
        for name in ["target", ".git", "a/b", "..", "app"] {
            let mut spec = good.clone();
            let entry = spec["source_roots"]
                .as_object_mut()
                .unwrap()
                .remove("dep")
                .unwrap();
            spec["source_roots"][if name == "app" { "APP" } else { name }] = entry;
            bad.push(spec);
        }
        for spec in bad {
            assert!(
                SourcePreparation::parse(base, &spec, PreparationContext::RemoteRequest).is_err(),
                "{spec}"
            );
        }
        let mut spec = good;
        spec["command_context"]["env"]["HOME"] = json!("never-echo-secret-value");
        let error = SourcePreparation::parse(base, &spec, PreparationContext::RemoteRequest)
            .unwrap_err()
            .to_string();
        assert!(error.contains("worker-owned"));
        assert!(!error.contains("never-echo-secret-value"));
    }

    #[test]
    fn relative_roots_and_root_and_file_count_limits_are_explicit() {
        let base = Path::new("/source-base");
        let mut spec = specification(Path::new("libs/dep"));
        let plan =
            SourcePreparation::parse(base, &spec, PreparationContext::RemoteRequest).unwrap();
        assert_eq!(
            plan.roots,
            vec![
                ("app".into(), base.to_path_buf()),
                ("dep".into(), base.join("libs/dep"))
            ]
        );
        let roots: serde_json::Map<String, Value> = (0..MAX_SOURCE_ROOTS)
            .map(|index| (format!("r{index}"), json!({"path":".", "files":["lib.rs"]})))
            .collect();
        spec["source_roots"] = Value::Object(roots);
        assert_eq!(
            SourcePreparation::parse(base, &spec, PreparationContext::RemoteRequest)
                .unwrap()
                .root_count(),
            MAX_SOURCE_ROOTS
        );
        spec["source_roots"]["overflow"] = json!({"path":".", "files":["lib.rs"]});
        assert!(SourcePreparation::parse(base, &spec, PreparationContext::RemoteRequest).is_err());
        let files: Vec<_> = (0..MAX_SOURCE_FILES / 2)
            .map(|index| format!("f{index}"))
            .collect();
        spec["source_roots"] =
            json!({"app":{"path":".","files":files}, "dep":{"path":"libs/dep","files":files}});
        SourcePreparation::parse(base, &spec, PreparationContext::RemoteRequest).unwrap();
        spec["source_roots"]["dep"]["files"]
            .as_array_mut()
            .unwrap()
            .push(json!("one-more"));
        assert!(SourcePreparation::parse(base, &spec, PreparationContext::RemoteRequest).is_err());
    }

    #[test]
    fn missing_or_nonregular_dependency_never_creates_a_partial_bundle() {
        let app = tempfile::tempdir().unwrap();
        let dep = tempfile::tempdir().unwrap();
        checkouts(app.path(), dep.path());
        std::os::unix::fs::symlink("src/lib.rs", dep.path().join("alias")).unwrap();
        let owner = tempfile::tempdir().unwrap();
        for case in 0..3 {
            let mut spec = specification(dep.path());
            match case {
                0 => spec["source_roots"]["dep"]["path"] = json!(dep.path().join("missing")),
                1 => spec["source_roots"]["dep"]["files"] = json!(["missing.rs"]),
                _ => spec["source_roots"]["dep"]["files"] = json!(["alias"]),
            }
            let destination = owner.path().join(format!("bundle-{case}"));
            assert!(prepare_source_bundle(app.path(), &spec, &destination).is_err());
            assert!(!destination.exists());
        }
    }

    #[test]
    fn unresolved_root_declarations_are_never_execution_requests() {
        let app = tempfile::tempdir().unwrap();
        let dep = tempfile::tempdir().unwrap();
        checkouts(app.path(), dep.path());
        let owner = tempfile::tempdir().unwrap();
        let bundle = owner.path().join("bundle");
        let spec = specification(dep.path());
        prepare_source_bundle(app.path(), &spec, &bundle).unwrap();
        let request: Value =
            serde_json::from_slice(&fs::read(bundle.join("request.json")).unwrap()).unwrap();
        for with_manifest in [true, false] {
            let mut request = request.clone();
            request["source_roots"] = spec["source_roots"].clone();
            if !with_manifest {
                request.as_object_mut().unwrap().remove("source_manifest");
                request["workspace_backing"] = json!("/ws");
            }
            assert!(crate::coord::worker_delivery::validate_request(&request).is_err());
        }
    }

    #[test]
    fn dependency_change_changes_saved_identity_without_replacing_the_old_bundle() {
        let app = tempfile::tempdir().unwrap();
        let dep = tempfile::tempdir().unwrap();
        checkouts(app.path(), dep.path());
        let owner = tempfile::tempdir().unwrap();
        let first = owner.path().join("first");
        let spec = specification(dep.path());
        let before = prepare_source_bundle(app.path(), &spec, &first).unwrap();
        let old_request = fs::read(first.join("request.json")).unwrap();
        fs::write(
            dep.path().join("src/lib.rs"),
            b"pub fn answer() -> u32 { 99 }\n",
        )
        .unwrap();
        let after = prepare_source_bundle(app.path(), &spec, &owner.path().join("second")).unwrap();
        assert_ne!(before["manifest_sha256"], after["manifest_sha256"]);
        assert_ne!(before["request_sha256"], after["request_sha256"]);
        assert_eq!(
            prepare_source_bundle(app.path(), &spec, &first)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(first.join("request.json")).unwrap(), old_request);
        assert_eq!(
            fs::read(first.join("source/dep/src/lib.rs")).unwrap(),
            b"pub fn answer() -> u32 { 42 }\n"
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod selected_route_tests {
    use super::*;
    use crate::coord::source_delivery::{prepare_source_template, request_manifest};
    use rabs_sandbox::cargo_home::{CargoHomeProjection, ISOLATED_CARGO_HOME_SOURCE_VERSION};
    use rabs_sandbox::source_transfer::{MAX_SOURCE_CHUNK, SourceReceiver};
    use serde_json::json;
    use std::fs;
    use std::process::Command;
    use std::time::Duration;

    #[test]
    fn captured_stdin_cargo_preparation_uses_the_same_sealed_source_snapshot() {
        if cargo::ran_in_private_tmp(
            module_path!(),
            "captured_stdin_cargo_preparation_uses_the_same_sealed_source_snapshot",
        ) {
            return;
        }
        let owner = tempfile::tempdir().unwrap();
        let source = owner.path().join("source");
        fs::create_dir_all(source.join("app/src")).unwrap();
        fs::create_dir(source.join("inputs")).unwrap();
        fs::write(
            source.join("app/Cargo.toml"),
            "[package]\nname='stdin-preparation'\nversion='0.1.0'\nedition='2024'\n[workspace]\n",
        )
        .unwrap();
        fs::write(
            source.join("app/Cargo.lock"),
            "version=4\n[[package]]\nname='stdin-preparation'\nversion='0.1.0'\n",
        )
        .unwrap();
        fs::write(source.join("app/src/main.rs"), "fn main() {}\n").unwrap();
        let bytes = b"\0runtime input\xff\n";
        fs::write(source.join("inputs/request.bin"), bytes).unwrap();
        let specification = json!({
            "kind":"canonical-exec", "request_id":71,
            "program":"/__rabs/toolchain/bin/cargo", "toolchain_backing":"/captured-sdk",
            "args":["run", "--locked", "--offline", "--message-format=json",
                "--manifest-path", "/__rabs/workspace/app/Cargo.toml", "--target-dir", "/__rabs/out/cargo"],
            "cargo_source":{"manifest":"app/Cargo.toml"},
            "artifacts":{"unit":"cargo", "tree":"tree-files-v1", "files":[], "cargo":"cargo-run-json-v1"},
            "captured_stdin":{"version":"source-file-stdin-v1", "path":"inputs/request.bin"},
        });
        let plan =
            SourcePreparation::parse(&source, &specification, PreparationContext::RemoteRequest)
                .unwrap();
        let upload = plan
            .capture_controlled(None, &PreparationControl::uncontrolled())
            .unwrap();
        fs::write(source.join("inputs/request.bin"), b"changed after capture").unwrap();
        assert_eq!(upload.file_bytes("inputs/request.bin").unwrap(), bytes);
        let mut request = specification.clone();
        request.as_object_mut().unwrap().remove("cargo_source");
        request["source_manifest"] = upload.wire_manifest();
        super::super::validate_request(&request).unwrap();
        let manifest = request_manifest(&request).unwrap().unwrap();
        let expected = rabs_sandbox::captured_stdin::validate_request(&request, Some(&manifest))
            .unwrap()
            .unwrap();
        assert_eq!(expected.len, bytes.len() as u64);
        assert_eq!(expected.sha256, <[u8; 32]>::from(Sha256::digest(bytes)));

        for path in ["../outside", "/dev/stdin", ".git/config", ".env"] {
            let mut refused = specification.clone();
            refused["captured_stdin"]["path"] = json!(path);
            assert!(
                SourcePreparation::parse(&source, &refused, PreparationContext::RemoteRequest)
                    .is_err(),
                "{path}"
            );
        }
        let mut missing = specification;
        missing["captured_stdin"]["path"] = json!("inputs/absent.bin");
        let plan =
            SourcePreparation::parse(&source, &missing, PreparationContext::RemoteRequest).unwrap();
        assert!(
            plan.capture_controlled(None, &PreparationControl::uncontrolled())
                .is_err()
        );
    }

    #[test]
    fn allocated_selected_preparation_uses_captured_sdk_and_replays_through_worker_projection() {
        if cargo::ran_in_private_tmp(
            module_path!(),
            "allocated_selected_preparation_uses_captured_sdk_and_replays_through_worker_projection",
        ) {
            return;
        }
        let owner = crate::test_util::private_tempdir();
        let root = owner.path();
        let tools = root.join("tools");
        let source = root.join("source");
        let approved = root.join("approved");
        let namespace = "index.crates.io-1949cf8c6b5b557f";
        let index = approved.join("registry/index").join(namespace);
        for directory in [
            tools.clone(),
            source.join("src"),
            index.join(".cache/ro/ut"),
            root.join("home"),
        ] {
            fs::create_dir_all(directory).unwrap();
        }
        // Resolve an actually installed compiler; the shipping entrypoint below
        // must capture this SDK before it runs Cargo's selected source planner.
        let cargo = cargo::local_tool("cargo", &tools).unwrap();
        let sdk = cargo.parent().unwrap().parent().unwrap();
        assert!(sdk.join("bin/rustc").is_file());
        fs::write(
            source.join("Cargo.toml"),
            "[package]\nname='selected-route'\nversion='0.1.0'\nedition='2021'\n\
             [dependencies]\nroute-unused={version='=1.0.0',optional=true}\n",
        )
        .unwrap();
        fs::write(source.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n").unwrap();
        let checksum = "0".repeat(64);
        fs::write(source.join("Cargo.lock"), format!(
            "version=4\n[[package]]\nname='selected-route'\nversion='0.1.0'\ndependencies=['route-unused']\n\
             [[package]]\nname='route-unused'\nversion='1.0.0'\n\
             source='registry+https://github.com/rust-lang/crates.io-index'\nchecksum='{checksum}'\n",
        )).unwrap();
        fs::write(
            index.join("config.json"),
            br#"{"dl":"https://static.crates.io/crates","api":"https://crates.io"}"#,
        )
        .unwrap();
        let mut record = vec![3, 2, 0, 0, 0];
        record.extend_from_slice(b"etag: \"selected-route\"\0");
        record.extend_from_slice(b"1.0.0\0");
        record.extend_from_slice(&serde_json::to_vec(&json!({
            "name":"route-unused","vers":"1.0.0","deps":[],"cksum":checksum,"features":{},"yanked":false,
        })).unwrap());
        record.push(0);
        let record_path = index.join(".cache/ro/ut/route-unused");
        fs::write(&record_path, record).unwrap();
        // No .crate exists: its checksum is resolution data only because this
        // package is optional and absent from the requested compilation graph.
        let specification = json!({
            "kind":"canonical-exec","request_id":"allocate",
            "program":"/__rabs/toolchain/bin/cargo",
            "args":["check","--locked","--offline","--message-format=json",
                "--manifest-path","/__rabs/workspace/Cargo.toml","--target-dir","/__rabs/out/cargo"],
            "command_context":{"version":"env-cwd-v1","cwd":"/__rabs/workspace",
                "env":{"CARGO_INCREMENTAL":"0"}},
            "toolchain_source":sdk,
            "cargo_source":{"manifest":"Cargo.toml","cargo_home_source":approved,
                "selection":"cargo-unit-graph-v1"},
            "artifacts":{"unit":"cargo","tree":"tree-files-v1","files":[],"cargo":"cargo-json-v1"},
        });
        let bundle = root.join("bundle");
        let prepared = prepare_source_template(&source, &specification, &bundle).unwrap();
        assert_eq!(prepared["kind"], "prepared-source-template");
        assert_eq!(prepared["request_id"], "allocate");
        assert_eq!(prepared["executed"], false);
        let request: Value =
            serde_json::from_slice(&fs::read(bundle.join("request.json")).unwrap()).unwrap();
        assert_eq!(request["args"], specification["args"]);
        assert_eq!(request["command_context"], specification["command_context"]);
        assert_eq!(
            request["cargo_home"]["version"],
            ISOLATED_CARGO_HOME_SOURCE_VERSION
        );
        assert!(request.get("cargo_source").is_none());
        assert!(request.get("toolchain_source").is_none());
        assert!(request.get("toolchain_identity").is_some());
        let manifest = request_manifest(&request).unwrap().unwrap();
        assert!(
            manifest
                .files()
                .iter()
                .all(|file| !file.path.ends_with(".crate"))
        );
        assert!(
            manifest
                .files()
                .iter()
                .any(|file| file.path.ends_with(".cache/ro/ut/route-unused"))
        );
        let projection = CargoHomeProjection::for_version(
            request["cargo_home"]["version"].as_str().unwrap(),
            request["cargo_home"]["prefix"].as_str().unwrap(),
            &manifest,
        )
        .unwrap();
        let mut receiver =
            SourceReceiver::create(&root.join("received"), manifest.clone()).unwrap();
        for file in manifest.files() {
            let bytes = fs::read(bundle.join("source").join(&file.path)).unwrap();
            for (index, chunk) in bytes.chunks(MAX_SOURCE_CHUNK).enumerate() {
                receiver
                    .write_chunk(
                        &file.path,
                        (index * MAX_SOURCE_CHUNK) as u64,
                        chunk,
                        Sha256::digest(chunk).into(),
                    )
                    .unwrap();
            }
        }
        receiver.seal().unwrap();
        let projected = projection
            .prepare(&receiver, &root.join("worker-inputs"), || false)
            .unwrap();
        let workspace = projected.projected_workspace().unwrap();
        assert!(!workspace.join("rabs-cargo-home").exists());
        assert!(!projected.root().join("registry/cache").exists());
        // The exact saved selection now owns source and sparse-index bytes.
        // Replaying it cannot fall through to the original workspace/home.
        fs::write(
            source.join("src/lib.rs"),
            "compile_error!(\"mutable original\");\n",
        )
        .unwrap();
        fs::write(&record_path, b"mutated original index").unwrap();
        let captured_sdk = PathBuf::from(prepared["toolchain_root"].as_str().unwrap());
        assert_ne!(captured_sdk, sdk);
        let mut replay = Command::new(captured_sdk.join("bin/cargo"));
        replay
            .env_clear()
            .current_dir(workspace)
            .env("HOME", root.join("home"))
            .env("CARGO_HOME", projected.root())
            .env("RUSTC", captured_sdk.join("bin/rustc"))
            .env(
                "PATH",
                format!("{}/bin:/usr/bin:/bin", captured_sdk.display()),
            )
            .env("LD_LIBRARY_PATH", captured_sdk.join("lib"))
            .env("CARGO_INCREMENTAL", "0")
            .args([
                "check",
                "--locked",
                "--offline",
                "--message-format=json",
                "--manifest-path",
            ])
            .arg(workspace.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(root.join("worker-target"));
        let output =
            cargo::bounded_command(replay, root, Duration::from_secs(30), 8 * 1024 * 1024).unwrap();
        assert!(String::from_utf8_lossy(&output).lines().any(|line| {
            serde_json::from_str::<Value>(line).is_ok_and(|message| {
                message["reason"] == "build-finished" && message["success"] == true
            })
        }));
    }
}
