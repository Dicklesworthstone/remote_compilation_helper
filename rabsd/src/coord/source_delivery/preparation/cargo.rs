//! Bounded local Cargo graph discovery from retained, coherent source bytes.
//!
//! Supports locked local workspaces and explicitly approved registry/Git vendor trees.
//! Directory-source files and lock checksums are validated before reuse. The
//! approved anchor is the upload boundary, not a guessed set of Rust files:
//! build scripts, include! inputs, and optional/target dependencies retain their
//! relative layout. No descriptor, cache authority, or compiler result is minted.

mod git;
mod graph;
mod registry;
mod selection;
mod vendor;

use super::super::control::{PreparationRootGuard, UnconfirmedCleanup};
use super::{PreparationContext, PreparationControl, capture_error};
use rabs_asupersync::process_groups::ManagedProcessGroup;
use rabs_asupersync::region_tree::Attribution;
use rabs_asupersync::stream_drain::{DrainLimits, DrainedOutput};
use rabs_sandbox::cargo_check::CompilationCommand;
use rabs_sandbox::snapshot_capture::{
    MemberKind, SealedSourceSnapshot, capture_sealed_source_cancellable,
};
use rabs_sandbox::source_transfer::{MAX_SOURCE_BYTES, MAX_SOURCE_FILES};
use registry::RegistryCache;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use vendor::{SourceReplacements, VendoredSources};

const OUTPUT_LIMIT: u64 = 8 * 1024 * 1024;
const METADATA_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PACKAGES: usize = 1024;

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn require(condition: bool, message: &str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(invalid(message))
    }
}

#[derive(Debug)]
pub(super) struct CargoSource {
    manifest: String,
    vendor: Option<String>,
    cargo_home_source: Option<PathBuf>,
    selection: Option<selection::SelectedCommand>,
}

impl CargoSource {
    #[cfg(test)]
    pub(super) fn parse(value: &Value) -> io::Result<Self> {
        Self::parse_inner(value, None, PreparationContext::RemoteRequest)
    }

    pub(super) fn parse_request(
        value: &Value,
        request: &Value,
        context: PreparationContext,
    ) -> io::Result<Self> {
        Self::parse_inner(value, Some(request), context)
    }

    fn parse_inner(
        value: &Value,
        request: Option<&Value>,
        context: PreparationContext,
    ) -> io::Result<Self> {
        require(
            value.as_object().is_some_and(|fields| {
                fields.contains_key("manifest")
                    && fields.keys().all(|key| {
                        matches!(
                            key.as_str(),
                            "manifest" | "vendor" | "cargo_home_source" | "selection"
                        )
                    })
            }),
            "cargo_source requires manifest and optional vendor, cargo_home_source or selection",
        )?;
        let manifest = value["manifest"]
            .as_str()
            .ok_or_else(|| invalid("cargo_source manifest must be a relative Cargo.toml path"))?;
        require(
            manifest.len() <= 4096
                && !manifest.contains(['\\', ':'])
                && !manifest.chars().any(char::is_control)
                && manifest
                    .split('/')
                    .all(|part| !part.is_empty() && !matches!(part, "." | ".."))
                && Path::new(manifest)
                    .file_name()
                    .is_some_and(|name| name == "Cargo.toml"),
            "cargo_source manifest must be a safe relative Cargo.toml path",
        )?;
        // Bind the opt-in to the actual execution request before opening even
        // the explicitly approved cache. There is no second feature selector.
        let selection = value
            .get("selection")
            .map(|version| {
                require(
                    version.as_str() == Some(selection::VERSION),
                    "unsupported Cargo source selection version",
                )?;
                selection::SelectedCommand::parse(
                    request.ok_or_else(|| {
                        invalid("selected Cargo preparation requires its execution request")
                    })?,
                    manifest,
                    context,
                )
            })
            .transpose()?;
        let vendor = value
            .get("vendor")
            .map(|value| {
                let directory = value
                    .as_str()
                    .ok_or_else(|| invalid("cargo_source vendor must be a string"))?;
                vendor::validate_directory(directory)?;
                Ok::<_, io::Error>(directory.to_owned())
            })
            .transpose()?;
        let cargo_home_source = value
            .get("cargo_home_source")
            .map(registry::approved_home)
            .transpose()?;
        require(
            vendor.is_none() || cargo_home_source.is_none(),
            "cargo_source vendor and cargo_home_source are mutually exclusive",
        )?;
        Ok(Self {
            manifest: manifest.to_owned(),
            vendor,
            cargo_home_source,
            selection,
        })
    }

    pub(super) fn manifest(&self) -> &str {
        &self.manifest
    }

    pub(super) fn requires_selected_toolchain(&self) -> bool {
        self.selection.is_some()
    }

    pub(super) fn cargo_home_projection(&self) -> Option<Value> {
        self.cargo_home_source.as_ref().map(|_| {
            json!({"version":rabs_sandbox::cargo_home::ISOLATED_CARGO_HOME_SOURCE_VERSION,
                "prefix":registry::CACHE_PREFIX})
        })
    }

    pub(super) fn validate_cache_boundary(&self, source: &Path) -> io::Result<()> {
        if let Some(home) = &self.cargo_home_source {
            let source = fs::canonicalize(source)?;
            require(
                !source.starts_with(home) && !home.starts_with(&source),
                "cargo_home_source must be separate from the approved source anchor",
            )?;
        }
        Ok(())
    }

    /// Return retained input bytes and their explicit selection. The coordinator
    /// constructs and validates the transport projection from this same image.
    #[cfg(test)]
    pub(super) fn prepare(
        &self,
        image: Arc<SealedSourceSnapshot>,
        selected_toolchain: Option<&Path>,
    ) -> io::Result<(Arc<SealedSourceSnapshot>, Vec<String>)> {
        self.prepare_controlled(
            image,
            selected_toolchain,
            &PreparationControl::uncontrolled(),
        )
    }

    pub(super) fn prepare_controlled(
        &self,
        image: Arc<SealedSourceSnapshot>,
        selected_toolchain: Option<&Path>,
        control: &PreparationControl<'_>,
    ) -> io::Result<(Arc<SealedSourceSnapshot>, Vec<String>)> {
        control.checkpoint()?;
        require(
            self.selection.is_none() || selected_toolchain.is_some(),
            "selected Cargo preparation requires the captured execution toolchain",
        )?;
        let vendor = self
            .vendor
            .as_deref()
            .map(|directory| VendoredSources::verify(&image, &self.manifest, directory, control))
            .transpose()?;
        let files = validate_capture_controlled(
            &image,
            &self.manifest,
            vendor.as_ref(),
            self.cargo_home_source.is_some(),
            control,
        )?;
        if self.selection.is_some() {
            selection::validate_host_independent_config(&image, &self.manifest, control)?;
        }
        control.checkpoint()?;
        // Planning starts only after a complete paired capture. Cargo never sees
        // a mutable original checkout or a mixture of pre/post-mutation files.
        let planning = tempfile::Builder::new()
            .prefix("rabs-cargo-source-")
            .tempdir()?;
        let planning_root = fs::canonicalize(planning.path())?;
        reject_ancestor_configuration(&planning_root)?;
        image
            .materialize_into_cancellable(&planning_root.join("image"), || control.is_cancelled())
            .map_err(|error| capture_error("Cargo planning copy failed", error))?;
        let root = fs::canonicalize(planning_root.join("image/workspace"))?;
        let tools = planning_root.join("tools");
        fs::create_dir(&tools)?;
        let (cargo, rustc) = if let Some(toolchain) = selected_toolchain {
            let cargo = toolchain.join("bin/cargo");
            let rustc = toolchain.join("bin/rustc");
            for program in [&cargo, &rustc] {
                require(
                    fs::symlink_metadata(program)?.is_file(),
                    "selected planning toolchain requires ordinary cargo and rustc executables",
                )?;
            }
            (cargo, rustc)
        } else {
            let cargo = local_tool_controlled("cargo", &tools, control)?;
            let rustc = match std::env::var_os("RUSTC") {
                Some(_) => local_tool_controlled("rustc", &tools, control)?,
                None if cargo
                    .parent()
                    .is_some_and(|parent| parent.join("rustc").is_file()) =>
                {
                    cargo
                        .parent()
                        .ok_or_else(|| invalid("Cargo executable parent"))?
                        .join("rustc")
                }
                None => local_tool_controlled("rustc", &tools, control)?,
            };
            (cargo, rustc)
        };
        let graph_program = self
            .selection
            .as_ref()
            .map(|selection| selection.graph_program(&cargo))
            .transpose()?;
        let home = planning_root.join("home");
        fs::create_dir(&home)?;
        let cargo_home = planning_root.join("cargo-home");
        fs::create_dir(&cargo_home)?;
        let registry = self
            .cargo_home_source
            .as_ref()
            .map(|approved| {
                let mut locate = planning_command(
                    &cargo,
                    &rustc,
                    &root,
                    &self.manifest,
                    &planning_root,
                    selected_toolchain,
                )?;
                if let Some(selection) = &self.selection {
                    selection.configure(&mut locate, &rustc, &planning_root);
                }
                locate
                    .args(["locate-project", "--workspace", "--message-format=json"])
                    .arg("--manifest-path")
                    .arg(root.join(&self.manifest));
                let located: Value = serde_json::from_slice(&bounded_command_controlled(
                    locate,
                    &planning_root,
                    METADATA_TIMEOUT,
                    OUTPUT_LIMIT,
                    control,
                )?)
                .map_err(|_| invalid("invalid Cargo workspace location"))?;
                let workspace_manifest = captured_metadata_path(&image, &root, &located["root"])?;
                let lock = workspace_manifest
                    .parent()
                    .ok_or_else(|| invalid("Cargo workspace manifest parent"))?
                    .join("Cargo.lock")
                    .strip_prefix(&root)
                    .map_err(|_| invalid("Cargo workspace lock escapes captured source"))?
                    .to_path_buf();
                RegistryCache::capture_controlled(
                    &image,
                    &lock,
                    approved,
                    &cargo_home,
                    self.selection.is_some(),
                    control,
                )
            })
            .transpose()?;
        let mut command = planning_command(
            &cargo,
            &rustc,
            &root,
            &self.manifest,
            &planning_root,
            selected_toolchain,
        )?;
        if let Some(selection) = &self.selection {
            selection.configure(&mut command, &rustc, &planning_root);
        }
        command
            .args([
                "metadata",
                "--format-version=1",
                "--locked",
                "--offline",
                if self.selection.is_some() {
                    "--no-deps"
                } else {
                    "--all-features"
                },
            ])
            .arg("--manifest-path")
            .arg(root.join(&self.manifest));
        let output = bounded_command_controlled(
            command,
            &planning_root,
            METADATA_TIMEOUT,
            OUTPUT_LIMIT,
            control,
        )?;
        control.checkpoint()?;
        let mut metadata: Value = serde_json::from_slice(&output)
            .map_err(|error| invalid(&format!("invalid Cargo metadata JSON: {error}")))?;
        if let Some(vendor) = &vendor {
            vendor.bind_reported_paths(&root, &mut metadata, control)?;
        }
        let selected_archives = if let Some(selection) = &self.selection {
            let package_id = if let Some(package) = selection.run_package() {
                let mut package_command = planning_command(
                    &cargo,
                    &rustc,
                    &root,
                    &self.manifest,
                    &planning_root,
                    selected_toolchain,
                )?;
                selection.configure(&mut package_command, &rustc, &planning_root);
                package_command
                    .args(["pkgid", "--locked", "--offline", "--package", package])
                    .arg("--manifest-path")
                    .arg(root.join(&self.manifest));
                let output = bounded_command_controlled(
                    package_command,
                    &planning_root,
                    METADATA_TIMEOUT,
                    OUTPUT_LIMIT,
                    control,
                )?;
                Some(
                    std::str::from_utf8(&output)
                        .map_err(|_| invalid("selected Cargo pkgid is not UTF-8"))?
                        .trim_end_matches(['\n', '\r'])
                        .to_owned(),
                )
            } else {
                None
            };
            // Cargo's native unit graph contains both target units and host
            // build-script/proc-macro units. Target-filtered metadata cannot
            // stand in for that closure. Run planning resolves one exact
            // binary/example without executing it; harness/program arguments
            // remain exclusively in the original execution request. Clippy
            // instead uses its captured executable and sibling lint driver,
            // with the same lint tail after all nonexecuting Cargo controls.
            let mut graph = planning_command(
                graph_program
                    .as_deref()
                    .ok_or_else(|| invalid("selected Cargo graph executable missing"))?,
                &rustc,
                &root,
                &self.manifest,
                &planning_root,
                selected_toolchain,
            )?;
            selection.configure(&mut graph, &rustc, &planning_root);
            if selection.command == CompilationCommand::Clippy {
                graph.env("CARGO", &cargo);
            }
            graph
                .args(selection.graph_arguments(&metadata, package_id.as_deref())?)
                .args([
                    "--locked",
                    "--offline",
                    "--unit-graph",
                    "-Zunstable-options",
                ])
                .arg("--manifest-path")
                .arg(root.join(&self.manifest))
                .arg("--target-dir")
                .arg(planning_root.join("target"))
                .args(selection.graph_tail_arguments()?);
            let output = bounded_command_controlled(
                graph,
                &planning_root,
                METADATA_TIMEOUT,
                OUTPUT_LIMIT,
                control,
            )?;
            let mut graph: Value = serde_json::from_slice(&output)
                .map_err(|error| invalid(&format!("invalid Cargo unit graph JSON: {error}")))?;
            if let Some(vendor) = &vendor {
                vendor.bind_reported_paths(&root, &mut graph, control)?;
            }
            Some(selection::validate_selected_graph(
                &image,
                &root,
                selection,
                &metadata,
                &graph,
                if let Some(vendor) = &vendor {
                    selection::SelectedSources::Vendor(vendor)
                } else if let Some(registry) = &registry {
                    selection::SelectedSources::CargoHome(registry, &cargo_home)
                } else {
                    selection::SelectedSources::Local
                },
                control,
            )?)
        } else {
            validate_metadata_controlled(
                &image,
                &root,
                &self.manifest,
                &metadata,
                vendor.as_ref(),
                registry
                    .as_ref()
                    .map(|registry| (registry, cargo_home.as_path())),
                control,
            )?;
            None
        };
        verify_planning_bytes_controlled(&image, &root, &files, control)?;
        if let Some(registry) = registry {
            let mut selected = files;
            selected.extend(
                registry
                    .materialize_controlled(
                        &root.join(registry::CACHE_PREFIX),
                        selected_archives.as_ref(),
                        control,
                    )?
                    .into_iter()
                    .map(|path| format!("{}/{path}", registry::CACHE_PREFIX)),
            );
            // Planning and byte comparison are complete; the private copy now
            // owns the derived inputs. Release the original retained maps before
            // paired recapture so a full cache does not require a third copy in
            // memory merely to construct the final transfer image.
            drop(registry);
            drop(image);
            let derived = Arc::new(
                capture_sealed_source_cancellable(
                    &[("workspace".to_owned(), root)],
                    false,
                    2,
                    MAX_SOURCE_BYTES,
                    || control.is_cancelled(),
                )
                .map_err(|error| capture_error("retained Cargo cache capture refused", error))?,
            );
            // This new image is derived solely from the retained source and
            // checksum-bound cache bytes. It is input delivery, not a resealed
            // authoritative action descriptor or a cache-publication claim.
            Ok((derived, selected))
        } else {
            Ok((image, files))
        }
    }
}

fn planning_command(
    cargo: &Path,
    rustc: &Path,
    root: &Path,
    manifest: &str,
    planning: &Path,
    selected_toolchain: Option<&Path>,
) -> io::Result<Command> {
    let mut command = Command::new(cargo);
    command
        .env_clear()
        .current_dir(
            root.join(manifest)
                .parent()
                .ok_or_else(|| invalid("Cargo manifest parent"))?,
        )
        .env("HOME", planning.join("home"))
        .env("CARGO_HOME", planning.join("cargo-home"))
        .env("RUSTC", rustc)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("CARGO_TARGET_DIR", planning.join("target"));
    if let Some(toolchain) = selected_toolchain {
        command.env("PATH", format!("{}/bin:/usr/bin:/bin", toolchain.display()));
        command.env("LD_LIBRARY_PATH", toolchain.join("lib"));
    } else {
        for key in ["PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
    }
    Ok(command)
}

#[cfg(test)]
fn validate_capture(
    image: &SealedSourceSnapshot,
    manifest: &str,
    vendor: Option<&VendoredSources>,
    cached_registry: bool,
) -> io::Result<Vec<String>> {
    validate_capture_controlled(
        image,
        manifest,
        vendor,
        cached_registry,
        &PreparationControl::uncontrolled(),
    )
}

fn validate_capture_controlled(
    image: &SealedSourceSnapshot,
    manifest: &str,
    vendor: Option<&VendoredSources>,
    cached_registry: bool,
    control: &PreparationControl<'_>,
) -> io::Result<Vec<String>> {
    let captured = image
        .manifest("workspace")
        .ok_or_else(|| invalid("missing captured Cargo anchor"))?;
    let mut files = Vec::new();
    for (path, kind) in &captured.members {
        control.checkpoint()?;
        require(
            !cached_registry
                || (path != registry::CACHE_PREFIX
                    && !path.starts_with(&format!("{}/", registry::CACHE_PREFIX))),
            "approved source collides with the reserved rabs-cargo-home directory",
        )?;
        require(
            !matches!(kind, MemberKind::Symlink { .. }),
            "automatic Cargo source preparation does not support symlinks",
        )?;
        if matches!(kind, MemberKind::Regular { .. }) {
            files.push(path.clone());
            require(
                files.len() <= MAX_SOURCE_FILES,
                "Cargo source anchor exceeds the file-count bound",
            )?;
        }
    }
    require(
        files.iter().any(|path| path == manifest),
        "Cargo manifest is absent from the captured anchor",
    )?;
    // The approved anchor is the complete upload boundary, not a declaration
    // that every fixture named Cargo.toml belongs to this command. Discover the
    // control-file closure before Cargo runs, retaining all other files as data.
    // Relevant path declarations are checked before metadata can follow them.
    let controls = graph::ControlInputs::discover_controlled(
        image,
        manifest,
        vendor,
        cached_registry,
        control,
    )?;
    let configs = active_cargo_configs(image, manifest)?;
    for path in &files {
        control.checkpoint()?;
        if configs.contains(path) {
            if let Some(vendor) = vendor {
                // The vendor adapter validates its one source-replacement
                // config, including the shared compiler settings below.
                require(
                    vendor.allows_config(path),
                    "vendor preparation does not admit another Cargo config layer",
                )?;
            } else {
                let bytes = image
                    .file_bytes("workspace", path)
                    .filter(|bytes| bytes.len() <= OUTPUT_LIMIT as usize)
                    .ok_or_else(|| invalid("missing or oversized captured Cargo config"))?;
                let text = std::str::from_utf8(bytes)
                    .map_err(|_| invalid("captured Cargo config is not UTF-8"))?;
                let value =
                    toml::from_str(text).map_err(|_| invalid("malformed captured Cargo config"))?;
                let base = Path::new(path)
                    .parent()
                    .and_then(Path::parent)
                    .ok_or_else(|| invalid("invalid captured Cargo config path"))?;
                if cached_registry {
                    registry::validate_cargo_config(&value, base)?;
                } else {
                    validate_cargo_config(&value, base, false)?;
                }
            }
        }
        if path == &controls.lock {
            let text = std::str::from_utf8(
                image
                    .file_bytes("workspace", path)
                    .filter(|bytes| bytes.len() <= OUTPUT_LIMIT as usize)
                    .ok_or_else(|| invalid("missing captured Cargo lockfile"))?,
            )
            .map_err(|_| invalid("Cargo lockfile is not UTF-8"))?;
            let lock: toml::Value = toml::from_str(text)
                .map_err(|error| invalid(&format!("captured Cargo lockfile {path}: {error}")))?;
            if let Some(vendor) = vendor {
                vendor.validate_lock_sources(&lock)?;
            } else if cached_registry {
                registry::validate_lock_sources(&lock)?;
            } else if let Some(packages) = lock.get("package").and_then(toml::Value::as_array) {
                require(
                    packages
                        .iter()
                        .all(|package| package.get("source").is_none()),
                    "automatic Cargo source preparation requires a lockfile containing only local packages",
                )?;
            }
        }
    }
    Ok(files)
}

/// Cargo discovers configuration from the invocation cwd upward, even when the
/// selected manifest belongs to a parent workspace. Configurations in member,
/// fixture or sibling directories outside that ancestor chain are source data.
fn active_cargo_configs(
    image: &SealedSourceSnapshot,
    manifest: &str,
) -> io::Result<BTreeSet<String>> {
    let captured = image
        .manifest("workspace")
        .ok_or_else(|| invalid("missing captured Cargo anchor"))?;
    let cwd = Path::new(manifest)
        .parent()
        .ok_or_else(|| invalid("Cargo manifest parent missing"))?;
    Ok(captured
        .members
        .iter()
        .filter(|(_, kind)| matches!(kind, MemberKind::Regular { .. }))
        .filter_map(|(path, _)| {
            let file = Path::new(path);
            let base = file.parent()?.parent()?;
            (is_cargo_config(file) && cwd.starts_with(base)).then(|| path.clone())
        })
        .collect())
}

fn is_cargo_config(path: &Path) -> bool {
    path.file_name()
        .is_some_and(|name| name == "config" || name == "config.toml")
        && path
            .parent()
            .and_then(Path::file_name)
            .is_some_and(|name| name == ".cargo")
}

/// Admit captured compiler configuration without delegating command, input or
/// output ownership to it. These bytes remain unchanged in both the planning
/// copy and the worker upload; Cargo owns config layering and flag precedence.
/// Source replacements need the vendor adapter's separate closure validation.
fn validate_cargo_config(value: &toml::Value, base: &Path, vendor_sources: bool) -> io::Result<()> {
    let top = value
        .as_table()
        .ok_or_else(|| invalid("captured Cargo config must be a table"))?;
    for (section, value) in top {
        match section.as_str() {
            "source" | "registries" if vendor_sources => {}
            "env" => validate_config_environment(value, base)?,
            "profile" => validate_cargo_profiles(value)?,
            "build" => {
                let build = value
                    .as_table()
                    .ok_or_else(|| invalid("Cargo build config must be a table"))?;
                for (name, value) in build {
                    require(
                        matches!(name.as_str(), "rustflags" | "rustdocflags"),
                        "captured Cargo build config supports only rustflags and rustdocflags",
                    )?;
                    validate_compiler_flags(value)?;
                }
            }
            "target" => {
                let targets = value
                    .as_table()
                    .filter(|targets| targets.len() <= 64)
                    .ok_or_else(|| invalid("Cargo target config must be a bounded table"))?;
                for (target, value) in targets {
                    // Named triples and Cargo's cfg selectors are not file
                    // paths. Cargo, rather than a second cfg parser, resolves
                    // and merges matching selectors in its ordinary order.
                    let named = !target.is_empty()
                        && target.len() <= 128
                        && target
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte));
                    let conditional = target.starts_with("cfg(")
                        && target.ends_with(')')
                        && target.len() <= 1024
                        && !target.chars().any(char::is_control);
                    require(
                        named || conditional,
                        "Cargo target config requires a named triple or cfg selector",
                    )?;
                    let fields = value
                        .as_table()
                        .ok_or_else(|| invalid("Cargo target settings must be a table"))?;
                    for (name, value) in fields {
                        require(
                            name == "rustflags",
                            "captured Cargo target config supports only rustflags",
                        )?;
                        validate_compiler_flags(value)?;
                    }
                }
            }
            "llvm-cov" => {
                // Stock Cargo does not consume this tool's exclude globs.
                // Retain this repository's existing metadata without treating
                // arbitrary unknown tables as permission to configure Cargo.
                let fields = value
                    .as_table()
                    .ok_or_else(|| invalid("llvm-cov metadata must be a table"))?;
                for (name, value) in fields {
                    require(name == "exclude", "unsupported llvm-cov metadata")?;
                    let patterns = value
                        .as_array()
                        .filter(|patterns| patterns.len() <= 256)
                        .ok_or_else(|| invalid("llvm-cov exclude must be a bounded array"))?;
                    for pattern in patterns {
                        require(
                            pattern.as_str().is_some_and(|pattern| {
                                pattern.len() <= 4096 && !pattern.chars().any(char::is_control)
                            }),
                            "llvm-cov exclude entries must be bounded strings",
                        )?;
                    }
                }
            }
            _ => return Err(invalid("unsupported captured Cargo configuration section")),
        }
    }
    Ok(())
}

fn cargo_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

/// Profiles are compiler settings, not authority to select another compiler or
/// read arbitrary paths. Keep the tables intact so Cargo merges workspace and
/// config profiles, resolves inheritance, and applies package/build overrides.
fn validate_cargo_profiles(value: &toml::Value) -> io::Result<()> {
    let profiles = value
        .as_table()
        .filter(|profiles| profiles.len() <= 64)
        .ok_or_else(|| invalid("Cargo profiles must be a bounded table"))?;
    for (name, settings) in profiles {
        require(
            cargo_profile_name(name),
            "captured Cargo profile names must be bounded literal names",
        )?;
        validate_profile_settings(settings, false)?;
    }
    Ok(())
}

fn validate_profile_settings(value: &toml::Value, overridden: bool) -> io::Result<()> {
    let settings = value
        .as_table()
        .filter(|settings| settings.len() <= 16)
        .ok_or_else(|| invalid("Cargo profile settings must be a bounded table"))?;
    for (name, value) in settings {
        let accepted = match name.as_str() {
            "inherits" if !overridden => value.as_str().is_some_and(cargo_profile_name),
            "build-override" if !overridden => {
                validate_profile_settings(value, true)?;
                true
            }
            "package" if !overridden => {
                let packages = value
                    .as_table()
                    .filter(|packages| packages.len() <= 128)
                    .ok_or_else(|| invalid("Cargo package profile overrides must be bounded"))?;
                for (selector, settings) in packages {
                    // These keys are Cargo package-ID selectors (including *),
                    // never paths to be opened by the preparation layer.
                    require(
                        !selector.is_empty()
                            && selector.len() <= 256
                            && !selector.chars().any(char::is_control),
                        "Cargo profile package selectors must be bounded literals",
                    )?;
                    validate_profile_settings(settings, true)?;
                }
                true
            }
            "opt-level" => {
                value
                    .as_integer()
                    .is_some_and(|value| (0..=3).contains(&value))
                    || value
                        .as_str()
                        .is_some_and(|value| matches!(value, "s" | "z"))
            }
            "debug" => {
                value.is_bool()
                    || value
                        .as_integer()
                        .is_some_and(|value| (0..=2).contains(&value))
                    || value.as_str().is_some_and(|value| {
                        matches!(
                            value,
                            "none"
                                | "limited"
                                | "full"
                                | "line-tables-only"
                                | "line-directives-only"
                        )
                    })
            }
            "split-debuginfo" => value
                .as_str()
                .is_some_and(|value| matches!(value, "off" | "packed" | "unpacked")),
            "strip" => {
                value.is_bool()
                    || value
                        .as_str()
                        .is_some_and(|value| matches!(value, "none" | "debuginfo" | "symbols"))
            }
            "debug-assertions" | "overflow-checks" => value.is_bool(),
            "lto" if !overridden => {
                value.is_bool()
                    || value
                        .as_str()
                        .is_some_and(|value| matches!(value, "thin" | "fat" | "off"))
            }
            "panic" if !overridden => value
                .as_str()
                .is_some_and(|value| matches!(value, "abort" | "unwind")),
            // Cargo owns the setting's precedence. The canonical frontend
            // supplies an explicit CARGO_INCREMENTAL policy, and enabled state
            // remains inside the worker's complete private target tree.
            "incremental" => value.is_bool(),
            "codegen-units" => value
                .as_integer()
                .is_some_and(|value| (1..=4096).contains(&value)),
            "rpath" if !overridden => value.is_bool(),
            _ => false,
        };
        require(
            accepted,
            "unsupported or invalid captured Cargo profile setting",
        )?;
    }
    Ok(())
}

/// Keep Cargo's environment table in the captured config, including its merge,
/// force and config-relative semantics. This only validates the input boundary:
/// neither the metadata probe nor the worker receives rewritten config bytes.
/// In particular, resolving a relative value here must not bake the temporary
/// planning directory into the request; Cargo resolves it again in its actual
/// canonical workspace before launching the compiler or a build script.
fn validate_config_environment(value: &toml::Value, base: &Path) -> io::Result<()> {
    use rabs_sandbox::process_context::{CommandContext, MAX_COMMAND_ENV_ENTRIES};

    let entries = value
        .as_table()
        .filter(|entries| entries.len() <= MAX_COMMAND_ENV_ENTRIES)
        .ok_or_else(|| invalid("Cargo env config must be a bounded table"))?;
    let mut environment = Vec::with_capacity(entries.len());
    for (name, setting) in entries {
        // Match the canonical frontend's application-environment boundary.
        // The common CommandContext validator below also owns the pinned base
        // environment and identifier/value/count/aggregate byte limits.
        require(
            !matches!(
                name.as_str(),
                "CARGO" | "RUSTC" | "RUSTDOC" | "RUSTFLAGS" | "RUSTDOCFLAGS" | "GLIBC_TUNABLES"
            ) && ![
                "CARGO_", "RUSTUP_", "RUSTC_", "RUSTDOC_", "CLIPPY_", "RABS_", "RCH_", "LD_",
                "DYLD_", "GIT_",
            ]
            .iter()
            .any(|prefix| name.starts_with(prefix)),
            "Cargo env config cannot replace worker, compiler or preparation controls",
        )?;
        let (text, relative) = if let Some(text) = setting.as_str() {
            (text, false)
        } else {
            let fields = setting
                .as_table()
                .ok_or_else(|| invalid("Cargo env entry requires a string or value table"))?;
            require(
                fields
                    .keys()
                    .all(|key| matches!(key.as_str(), "value" | "force" | "relative")),
                "Cargo env entry has an unsupported field",
            )?;
            for flag in ["force", "relative"] {
                require(
                    fields.get(flag).is_none_or(toml::Value::is_bool),
                    "Cargo env force and relative flags must be booleans",
                )?;
            }
            (
                fields
                    .get("value")
                    .and_then(toml::Value::as_str)
                    .ok_or_else(|| invalid("Cargo env entry requires a string value"))?,
                fields
                    .get("relative")
                    .and_then(toml::Value::as_bool)
                    .unwrap_or(false),
            )
        };
        let bounded = if relative {
            // Empty relative values designate the config's base directory.
            // All source members, including symlinks, are checked separately.
            contained_relative(base, if text.is_empty() { "." } else { text })?;
            let path = Path::new(rabs_sandbox::layout::WORKSPACE)
                .join(base)
                .join(text);
            let path = path
                .to_str()
                .ok_or_else(|| invalid("Cargo env path must be UTF-8"))?;
            require(
                path.len() <= 4096,
                "Cargo env relative path exceeds its bound",
            )?;
            path.to_owned()
        } else {
            text.to_owned()
        };
        environment.push((name.clone(), bounded));
    }
    CommandContext::new(rabs_sandbox::layout::WORKSPACE, environment).map_err(|_| {
        invalid("Cargo env config has an invalid or reserved name or exceeds its limits")
    })?;
    Ok(())
}

fn compiler_flag_arguments(value: &toml::Value) -> io::Result<Vec<&str>> {
    // Cargo splits string-form flags on whitespace; it does not shell-parse
    // them. Array elements retain their exact argument boundaries, including
    // spaces inside a cfg expression. Never normalize or rewrite either form.
    let flags = match value {
        toml::Value::String(text) if text.len() <= 16 * 1024 => {
            text.split_whitespace().collect::<Vec<_>>()
        }
        toml::Value::Array(values) if values.len() <= 256 => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .ok_or_else(|| invalid("Cargo compiler flag arrays require strings"))
            })
            .collect::<io::Result<Vec<_>>>()?,
        _ => {
            return Err(invalid(
                "Cargo compiler flags require a bounded string or array",
            ));
        }
    };
    require(
        flags.len() <= 256
            && flags.iter().map(|flag| flag.len()).sum::<usize>() <= 16 * 1024
            && flags.iter().all(|flag| {
                !flag.is_empty() && flag.len() <= 4096 && !flag.chars().any(char::is_control)
            }),
        "captured Cargo compiler flags exceed their bounds",
    )?;
    Ok(flags)
}

fn validate_compiler_flags(value: &toml::Value) -> io::Result<()> {
    let flags = compiler_flag_arguments(value)?;
    let mut flags = flags.into_iter();
    while let Some(flag) = flags.next() {
        if matches!(flag, "-g" | "-O") {
            continue;
        }
        let (option, value) = if matches!(
            flag,
            "--cfg"
                | "--check-cfg"
                | "-A"
                | "--allow"
                | "-W"
                | "--warn"
                | "-D"
                | "--deny"
                | "-F"
                | "--forbid"
                | "-C"
                | "--codegen"
                | "-Z"
        ) {
            (
                flag,
                flags
                    .next()
                    .ok_or_else(|| invalid("Cargo compiler flag lacks its value"))?,
            )
        } else if let Some((option, value)) = flag.split_once('=')
            && option.starts_with("--")
        {
            (option, value)
        } else if let Some(option) = ["-A", "-W", "-D", "-F", "-C", "-Z"]
            .into_iter()
            .find(|option| flag.starts_with(option))
        {
            (option, &flag[option.len()..])
        } else {
            return Err(invalid("unsupported captured Cargo compiler flag"));
        };
        require(
            !value.is_empty() && !value.starts_with(['-', '@']),
            "invalid captured Cargo compiler flag value",
        )?;
        match option {
            "--cfg" | "--check-cfg" => {}
            "-A" | "--allow" | "-W" | "--warn" | "-D" | "--deny" | "-F" | "--forbid" => {
                require(
                    value
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_:-".contains(&byte)),
                    "captured Cargo lint flags require a literal lint name",
                )?;
            }
            "-C" | "--codegen" => validate_scalar_codegen(value)?,
            "-Z" => {
                require(
                    value.strip_prefix("threads=").is_some_and(positive_count),
                    "captured Cargo unstable flags support only explicit bounded threads",
                )?;
            }
            _ => return Err(invalid("unsupported captured Cargo compiler option")),
        }
    }
    Ok(())
}

fn positive_count(value: &str) -> bool {
    !value.is_empty()
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value
            .parse::<u32>()
            .is_ok_and(|value| (1..=4096).contains(&value))
}

fn validate_scalar_codegen(value: &str) -> io::Result<()> {
    let (name, value) = value
        .split_once('=')
        .ok_or_else(|| invalid("captured Cargo codegen flags require explicit values"))?;
    let boolean = || {
        matches!(
            value,
            "y" | "yes" | "on" | "true" | "n" | "no" | "off" | "false"
        )
    };
    let accepted = match name {
        "opt-level" => matches!(value, "0" | "1" | "2" | "3" | "s" | "z"),
        "debuginfo" => matches!(
            value,
            "0" | "1"
                | "2"
                | "none"
                | "limited"
                | "full"
                | "line-tables-only"
                | "line-directives-only"
        ),
        "debug-assertions"
        | "overflow-checks"
        | "embed-bitcode"
        | "force-frame-pointers"
        | "force-unwind-tables" => boolean(),
        "codegen-units" => positive_count(value),
        "panic" => matches!(value, "abort" | "unwind"),
        "lto" => matches!(value, "thin" | "fat") || boolean(),
        "strip" => matches!(value, "none" | "debuginfo" | "symbols"),
        "split-debuginfo" => matches!(value, "off" | "packed" | "unpacked"),
        "code-model" => matches!(value, "tiny" | "small" | "kernel" | "medium" | "large"),
        "relocation-model" => matches!(
            value,
            "static" | "pic" | "pie" | "dynamic-no-pic" | "ropi" | "rwpi" | "ropi-rwpi" | "default"
        ),
        "target-cpu" => codegen_target_name(value),
        "target-feature" => {
            value.split(',').count() <= 128
                && value.split(',').all(|feature| {
                    feature
                        .strip_prefix(['+', '-'])
                        .is_some_and(codegen_target_name)
                })
        }
        _ => false,
    };
    require(
        accepted,
        "unsupported or non-scalar captured Cargo codegen option",
    )
}

fn codegen_target_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

// This is a containment preflight, not a second dependency resolver. Cargo owns
// graph resolution; checking path-bearing manifest fields before it runs prevents
// Cargo from opening absolute/escaping local dependencies outside the copy.
fn validate_manifest_paths(
    base: &Path,
    value: &toml::Value,
    sources: Option<&SourceReplacements>,
    vendored_git: bool,
) -> io::Result<()> {
    validate_manifest_paths_with_cache(base, value, sources, vendored_git, false)
}

fn validate_manifest_paths_with_cache(
    base: &Path,
    value: &toml::Value,
    sources: Option<&SourceReplacements>,
    vendored_git: bool,
    cached_git: bool,
) -> io::Result<()> {
    for field in ["package", "project"] {
        if let Some(package) = value.get(field) {
            for field in ["workspace", "readme", "license-file", "build"] {
                validate_path_field(base, package, field)?;
            }
            if !vendored_git
                && let (Some(sources), Some(path)) = (
                    sources,
                    package.get("workspace").and_then(toml::Value::as_str),
                )
            {
                sources.check_local_package_path(&contained_relative(base, path)?, false)?;
            }
            if let Some(scripts) = package.get("build").and_then(toml::Value::as_array) {
                for script in scripts {
                    if let Some(path) = script.as_str() {
                        contained_relative(base, path)?;
                    }
                }
            }
            // Cargo's package target JSON paths are interpreted relative to its
            // invocation cwd, not each package root. This initial mode accepts
            // named triples only, avoiding a second path-resolution policy.
            for field in ["default-target", "forced-target"] {
                if let Some(target) = package.get(field).and_then(toml::Value::as_str) {
                    require(
                        !target.is_empty()
                            && !target.ends_with(".json")
                            && !target.contains(['/', '\\', ':'])
                            && !target.chars().any(char::is_control),
                        "automatic Cargo source preparation requires named package targets, not target JSON paths",
                    )?;
                }
            }
        }
    }
    if let Some(library) = value.get("lib") {
        validate_path_field(base, library, "path")?;
    }
    for field in ["bin", "example", "test", "bench"] {
        if let Some(targets) = value.get(field).and_then(toml::Value::as_array) {
            for target in targets {
                validate_path_field(base, target, "path")?;
            }
        }
    }
    validate_dependency_sections(base, value, sources, vendored_git, cached_git)?;
    if let Some(targets) = value.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            validate_dependency_sections(base, target, sources, vendored_git, cached_git)?;
        }
    }
    if let Some(workspace) = value.get("workspace") {
        validate_dependency_sections(base, workspace, sources, vendored_git, cached_git)?;
        for field in ["members", "default-members", "exclude"] {
            if let Some(paths) = workspace.get(field).and_then(toml::Value::as_array) {
                for path in paths {
                    if let Some(path) = path.as_str() {
                        let path = contained_relative(base, path)?;
                        if !vendored_git
                            && field != "exclude"
                            && let Some(sources) = sources
                        {
                            sources.check_local_package_path(&path, true)?;
                        }
                    }
                }
            }
        }
        if let Some(package) = workspace.get("package") {
            for field in ["readme", "license-file"] {
                validate_path_field(base, package, field)?;
            }
        }
    }
    if let Some(patches) = value.get("patch").and_then(toml::Value::as_table) {
        for dependencies in patches.values() {
            validate_dependencies(base, dependencies, sources, vendored_git, cached_git)?;
        }
    }
    if let Some(replacements) = value.get("replace") {
        validate_dependencies(base, replacements, sources, vendored_git, cached_git)?;
    }
    Ok(())
}

fn validate_path_field(base: &Path, value: &toml::Value, field: &str) -> io::Result<()> {
    if let Some(path) = value.get(field).and_then(toml::Value::as_str) {
        contained_relative(base, path)?;
    }
    Ok(())
}

fn validate_dependency_sections(
    base: &Path,
    value: &toml::Value,
    sources: Option<&SourceReplacements>,
    vendored_git: bool,
    cached_git: bool,
) -> io::Result<()> {
    for field in [
        "dependencies",
        "dev-dependencies",
        "build-dependencies",
        "dev_dependencies",
        "build_dependencies",
    ] {
        if let Some(dependencies) = value.get(field) {
            validate_dependencies(base, dependencies, sources, vendored_git, cached_git)?;
        }
    }
    Ok(())
}

fn validate_dependencies(
    base: &Path,
    value: &toml::Value,
    sources: Option<&SourceReplacements>,
    vendored_git: bool,
    cached_git: bool,
) -> io::Result<()> {
    if let Some(dependencies) = value.as_table() {
        for dependency in dependencies.values() {
            if let Some(fields) = dependency.as_table() {
                if fields.contains_key("registry") || fields.contains_key("registry-index") {
                    if let Some(sources) = sources {
                        sources.check_registry_dependency(fields)?;
                    } else {
                        require(
                            cached_git,
                            "alternate registry dependencies require a verified vendor source or approved Cargo home",
                        )?;
                        registry::validate_dependency(fields)?;
                    }
                }
                if fields.contains_key("git") {
                    if let Some(sources) = sources {
                        sources.check_dependency(fields)?;
                    } else {
                        require(
                            cached_git,
                            "Git dependencies require an explicitly verified vendor source or approved Cargo home",
                        )?;
                        git::validate_dependency(fields)?;
                    }
                }
                // Cargo keeps original sibling paths in vendored Git manifests,
                // but resolves those dependencies from that Git source's directory
                // replacement. Do not reinterpret an ignored path as a local
                // input. The resolved package source/manifest/targets are checked
                // against the exact captured lock and vendor tree afterward.
                if !vendored_git {
                    validate_path_field(base, dependency, "path")?;
                    if let (Some(sources), Some(path)) = (
                        sources,
                        dependency.get("path").and_then(toml::Value::as_str),
                    ) {
                        sources
                            .check_local_package_path(&contained_relative(base, path)?, false)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn contained_relative(base: &Path, path: &str) -> io::Result<PathBuf> {
    require(
        !path.is_empty()
            && path.len() <= 4096
            && !path.contains(['\\', ':'])
            && !path.chars().any(char::is_control),
        "invalid Cargo source path declaration",
    )?;
    let mut relative = base.to_path_buf();
    for part in Path::new(path).components() {
        match part {
            Component::Normal(part) => relative.push(part),
            Component::CurDir => {}
            Component::ParentDir => require(
                relative.pop(),
                "Cargo source path escapes the approved anchor",
            )?,
            _ => {
                return Err(invalid(
                    "absolute Cargo source paths are outside the approved anchor",
                ));
            }
        }
    }
    Ok(relative)
}

fn reject_ancestor_configuration(path: &Path) -> io::Result<()> {
    let canonical = fs::canonicalize(path)?;
    for parent in canonical.ancestors() {
        for name in [
            ".cargo/config",
            ".cargo/config.toml",
            "Cargo.toml",
            "rust-toolchain",
            "rust-toolchain.toml",
        ] {
            match fs::symlink_metadata(parent.join(name)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
                Ok(_) => {
                    return Err(invalid(
                        "Cargo planning directory has ambient Cargo/rustup configuration",
                    ));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn local_tool(name: &str, scratch: &Path) -> io::Result<PathBuf> {
    local_tool_controlled(name, scratch, &PreparationControl::uncontrolled())
}

fn local_tool_controlled(
    name: &str,
    scratch: &Path,
    control: &PreparationControl<'_>,
) -> io::Result<PathBuf> {
    control.checkpoint()?;
    let selected = if let Some(explicit) = std::env::var_os(name.to_ascii_uppercase()) {
        let explicit = PathBuf::from(explicit);
        require(
            explicit.is_absolute(),
            "explicit planning tools must name absolute local executables",
        )?;
        explicit
    } else {
        let mut directories: Vec<PathBuf> = std::env::var_os("PATH")
            .map(|path| std::env::split_paths(&path).collect())
            .unwrap_or_default();
        if let Some(home) = std::env::var_os("HOME") {
            directories.push(PathBuf::from(home).join(".cargo/bin"));
        }
        directories
            .into_iter()
            .filter(|path| path.is_absolute())
            .map(|path| path.join(name))
            .find(|path| path.is_file())
            .ok_or_else(|| invalid(&format!("local {name} executable unavailable")))?
    };
    let resolved = fs::canonicalize(selected)?;
    if resolved.file_name().is_some_and(|file| file == "rustup") {
        // `which` selects an already installed toolchain without invoking a
        // captured rust-toolchain file. Disable rustup's automatic installation.
        let mut command = Command::new(resolved);
        command
            .env_clear()
            .current_dir(scratch)
            .args(["which", name])
            .env("RUSTUP_AUTO_INSTALL", "0");
        for key in [
            "HOME",
            "RUSTUP_HOME",
            "RUSTUP_TOOLCHAIN",
            "PATH",
            "LD_LIBRARY_PATH",
        ] {
            if let Some(value) = std::env::var_os(key) {
                command.env(key, value);
            }
        }
        let output = bounded_command_controlled(
            command,
            scratch,
            Duration::from_secs(5),
            64 * 1024,
            control,
        )?;
        let path = std::str::from_utf8(&output)
            .map_err(|_| invalid("rustup which returned non-UTF-8"))?
            .trim();
        let path = PathBuf::from(path);
        require(
            path.is_absolute() && path.is_file(),
            "rustup did not resolve an installed local tool",
        )?;
        return fs::canonicalize(path);
    }
    require(
        resolved.is_file(),
        "Cargo tool must be a local regular executable",
    )?;
    Ok(resolved)
}

struct OwnedGroup {
    process: Option<ManagedProcessGroup>,
    // A root remains charged during cancellation and residual descendant drain.
    root: Option<PreparationRootGuard>,
}

impl OwnedGroup {
    fn stop(&mut self) {
        if let Some(process) = &mut self.process {
            #[cfg(target_os = "linux")]
            if !process
                .leader_try_wait()
                .is_ok_and(|status| status.is_none())
                && process.refresh_members().is_ok_and(|count| count == 0)
            {
                return;
            }
            // A still-running, unreaped leader pins its own group identity.
            // Signal it before a fleet-wide procfs scan can spend the closure
            // budget. An exited leader still requires the membership check
            // above; the drain loop independently verifies complete closure.
            #[cfg(unix)]
            if let Some(group) = i32::try_from(process.pgid())
                .ok()
                .filter(|group| *group > 1)
                .and_then(rustix::process::Pid::from_raw)
            {
                // This is a safe native signal: cancellation cannot depend on
                // the supervisor PATH or wait for a signal-helper subprocess.
                let _ = rustix::process::kill_process_group(group, rustix::process::Signal::KILL);
            }
            let _ = process.kill_leader();
        }
    }

    fn retain_unresolved_root(&mut self) {
        if let Some(root) = self.root.take() {
            // An unresolved group still occupies execution capacity. Preserve
            // the charge until service restart; never advertise it as drained.
            std::mem::forget(root);
        }
    }

    fn drain(&mut self) -> io::Result<DrainedOutput> {
        // Keep the managed handle available for signaling throughout the
        // bounded closure proof. Consuming it before this proof could lose a
        // still-live group on a cleanup error or block on an unkillable leader.
        let deadline = Instant::now() + Duration::from_millis(500);
        self.stop();
        loop {
            let closure = (|| -> io::Result<bool> {
                let process = self
                    .process
                    .as_mut()
                    .ok_or_else(|| invalid("Cargo planning process was already drained"))?;
                Ok(process.leader_try_wait()?.is_some() && process.refresh_members()? == 0)
            })();
            match closure {
                Ok(true) => break,
                Err(error) => {
                    self.retain_unresolved_root();
                    return Err(io::Error::other(UnconfirmedCleanup(format!(
                        "Cargo planning process-group cleanup could not verify closure: {error}"
                    ))));
                }
                Ok(false) if Instant::now() >= deadline => {
                    self.retain_unresolved_root();
                    return Err(io::Error::other(UnconfirmedCleanup(
                        "Cargo planning process-group cleanup exceeded its bound with unresolved members"
                            .to_owned(),
                    )));
                }
                Ok(false) => {}
            }
            self.stop();
            std::thread::sleep(Duration::from_millis(10));
        }
        let process = self
            .process
            .take()
            .ok_or_else(|| invalid("Cargo planning process was already drained"))?;
        let group = process.pgid();
        let output = process.wait_with_bounded_drain_budget(
            &DrainLimits {
                resident_bound: 0,
                spill_dir: PathBuf::new(),
            },
            0,
            || true,
        );
        match output {
            Ok(output) if output.residual_group_members == 0 => Ok(output),
            Ok(_) => {
                self.retain_unresolved_root();
                Err(io::Error::other(UnconfirmedCleanup(
                    "Cargo planning process-group cleanup left unresolved members".to_owned(),
                )))
            }
            Err(error) => {
                if !rabs_asupersync::process_groups::members_from_proc(group)
                    .is_ok_and(|members| members.is_empty())
                {
                    self.retain_unresolved_root();
                    return Err(io::Error::new(
                        error.kind(),
                        UnconfirmedCleanup(format!(
                            "Cargo planning process-group cleanup could not verify closure: {error}"
                        )),
                    ));
                }
                Err(error)
            }
        }
    }
}

impl Drop for OwnedGroup {
    fn drop(&mut self) {
        if self.process.is_some() {
            // Normal returns drain explicitly. This final bounded attempt keeps
            // signaling ownership during unwinding or after failed cleanup;
            // an unproven closure retains its service root admission.
            let _ = self.drain();
        }
    }
}

/// Cargo looks for workspace configuration above its working directory. RCH
/// puts TMPDIR inside the checkout, and prepare() creates its own scratch there.
/// Move the entire fixture, including nested planning, into one private child.
#[cfg(all(test, target_os = "linux"))]
pub(super) fn ran_in_private_tmp(module: &str, test: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;

    let (_, module) = module.split_once("::").unwrap();
    let name = format!("{module}::{test}");
    const ISOLATED: &str = "RABS_TEST_CARGO_PRIVATE_TMP";
    if let Some(child) = std::env::var_os(ISOLATED) {
        assert_eq!(child, name.as_str());
        reject_ancestor_configuration(&std::env::temp_dir()).unwrap();
        return false;
    }

    let scratch = tempfile::Builder::new()
        .prefix("rabs-cargo-test-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    let mut isolated = Command::new(std::env::current_exe().unwrap());
    isolated
        .args(["--exact", &name, "--nocapture", "--test-threads=1"])
        .env(ISOLATED, &name)
        .env("TMPDIR", scratch.path().canonicalize().unwrap());
    let output = bounded_command(
        isolated,
        scratch.path(),
        Duration::from_secs(180),
        OUTPUT_LIMIT,
    )
    .unwrap();
    let output = String::from_utf8_lossy(&output);
    assert!(
        output.contains(&format!("test {name} ... ok"))
            && output.contains("1 passed; 0 failed; 0 ignored"),
        "isolated Cargo fixture must execute its named test: {output}"
    );
    true
}

#[cfg(test)]
pub(super) fn bounded_command(
    command: Command,
    scratch: &Path,
    timeout: Duration,
    limit: u64,
) -> io::Result<Vec<u8>> {
    bounded_command_controlled(
        command,
        scratch,
        timeout,
        limit,
        &PreparationControl::uncontrolled(),
    )
}

fn bounded_command_controlled(
    command: Command,
    scratch: &Path,
    timeout: Duration,
    limit: u64,
    control: &PreparationControl<'_>,
) -> io::Result<Vec<u8>> {
    bounded_command_with_input(command, scratch, timeout, limit, None, control)
}

fn bounded_command_with_input(
    mut command: Command,
    scratch: &Path,
    timeout: Duration,
    limit: u64,
    input: Option<&[u8]>,
    control: &PreparationControl<'_>,
) -> io::Result<Vec<u8>> {
    control.checkpoint()?;
    let logs = tempfile::Builder::new()
        .prefix("metadata-output-")
        .tempdir_in(scratch)?;
    let stdout = logs.path().join("stdout");
    let stderr = logs.path().join("stderr");
    let stdin = if let Some(input) = input {
        let path = logs.path().join("stdin");
        control.write_all(File::create(&path)?, input)?;
        Stdio::from(File::open(path)?)
    } else {
        Stdio::null()
    };
    command
        .stdin(stdin)
        .stdout(File::create(&stdout)?)
        .stderr(File::create(&stderr)?);
    let admission = control.acquire_root(timeout)?;
    let process = match ManagedProcessGroup::spawn_command(
        command,
        Attribution {
            build_operation: Some("local-cargo-source-preparation".to_owned()),
            ..Attribution::default()
        },
    ) {
        Ok(process) => process,
        Err(error) => {
            // A spawn error may follow child creation and an unverified census.
            // Retain capacity just as the managed drain does on unknown closure.
            std::mem::forget(admission);
            return Err(io::Error::new(
                error.kind(),
                UnconfirmedCleanup(format!(
                    "Cargo planning spawn did not prove process-group closure: {error}"
                )),
            ));
        }
    };
    let mut owned = OwnedGroup {
        process: Some(process),
        root: Some(admission),
    };
    let deadline = Instant::now() + timeout;
    let completion = (|| -> io::Result<std::process::ExitStatus> {
        loop {
            control.checkpoint()?;
            require(
                fs::metadata(&stdout)?.len() <= limit && fs::metadata(&stderr)?.len() <= limit,
                "Cargo metadata exceeded its output bound",
            )?;
            if let Some(status) = owned
                .process
                .as_mut()
                .ok_or_else(|| invalid("Cargo planning process missing"))?
                .leader_try_wait()?
            {
                return Ok(status);
            }
            require(
                Instant::now() < deadline,
                "Cargo metadata exceeded its runtime bound",
            )?;
            std::thread::sleep(Duration::from_millis(5));
        }
    })();
    // Cleanup failure takes precedence over success, timeout, or cancellation.
    // Drop remains the unwind guard, but cannot report a failed closure itself.
    owned.drain()?;
    let status = completion?;
    control.checkpoint()?;
    drop(owned);
    let read = |path: &Path| -> io::Result<Vec<u8>> {
        let bytes = control.read_bounded(File::open(path)?, limit.saturating_add(1))?;
        require(
            bytes.len() as u64 <= limit,
            "Cargo metadata exceeded its output bound",
        )?;
        Ok(bytes)
    };
    let errors = read(&stderr)?;
    require(
        status.success(),
        &format!(
            "locked offline Cargo metadata failed ({status}): {}",
            String::from_utf8_lossy(&errors[..errors.len().min(8192)])
        ),
    )?;
    read(&stdout)
}

fn captured_metadata_path<'a>(
    image: &SealedSourceSnapshot,
    root: &Path,
    value: &'a Value,
) -> io::Result<&'a Path> {
    let path = Path::new(
        value
            .as_str()
            .ok_or_else(|| invalid("Cargo metadata path missing"))?,
    );
    let relative = path
        .strip_prefix(root)
        .map_err(|_| invalid("Cargo metadata path escapes the captured anchor"))?;
    require(
        relative
            .components()
            .all(|part| matches!(part, Component::Normal(_))),
        "noncanonical Cargo metadata path",
    )?;
    let relative = relative
        .to_str()
        .ok_or_else(|| invalid("non-UTF-8 Cargo metadata path"))?;
    require(
        image.file_bytes("workspace", relative).is_some(),
        "Cargo metadata refers to an uncaptured source file",
    )?;
    Ok(path)
}

fn validate_metadata_packages_controlled<'a>(
    image: &SealedSourceSnapshot,
    root: &Path,
    manifest: &str,
    value: &'a Value,
    vendor: Option<&VendoredSources>,
    registry: Option<(&RegistryCache, &Path)>,
    control: &PreparationControl<'_>,
) -> io::Result<BTreeSet<&'a str>> {
    control.checkpoint()?;
    require(value["version"] == 1, "unsupported Cargo metadata format")?;
    let workspace = Path::new(
        value["workspace_root"]
            .as_str()
            .ok_or_else(|| invalid("Cargo workspace root missing"))?,
    );
    let relative_workspace = workspace
        .strip_prefix(root)
        .map_err(|_| invalid("Cargo workspace escapes the approved anchor"))?;
    require(
        relative_workspace
            .components()
            .all(|part| matches!(part, Component::Normal(_))),
        "noncanonical Cargo workspace root",
    )?;
    let lock = relative_workspace.join("Cargo.lock");
    require(
        lock.to_str()
            .is_some_and(|path| image.file_bytes("workspace", path).is_some()),
        "automatic Cargo source preparation requires the captured workspace Cargo.lock",
    )?;
    let locked = vendor
        .map(|vendor| vendor.bind_lock(image, &lock))
        .transpose()?;
    if let Some((registry, _)) = registry {
        registry.check_lock(&lock)?;
    }
    let packages = value["packages"]
        .as_array()
        .filter(|packages| !packages.is_empty() && packages.len() <= MAX_PACKAGES)
        .ok_or_else(|| invalid("Cargo package graph is missing or exceeds its bound"))?;
    let mut ids = BTreeSet::new();
    let mut selected = false;
    for package in packages {
        control.checkpoint()?;
        if let (Some(vendor), Some(locked)) = (vendor, locked.as_ref()) {
            vendor.check_package(root, package, locked)?;
        } else if let Some((registry, home)) = registry {
            registry.check_package(home, package, control)?;
        } else {
            require(
                package.get("source").is_some_and(Value::is_null),
                "registry and Git packages require an explicitly validated vendor source",
            )?;
        }
        let id = package["id"]
            .as_str()
            .ok_or_else(|| invalid("Cargo package identity missing"))?;
        require(ids.insert(id), "duplicate Cargo package identity")?;
        let external = package
            .get("source")
            .is_some_and(|source| !source.is_null());
        if registry.is_none() || !external {
            let path = captured_metadata_path(image, root, &package["manifest_path"])?;
            selected |= path == root.join(manifest);
        }
        let targets = package["targets"]
            .as_array()
            .filter(|targets| !targets.is_empty())
            .ok_or_else(|| invalid("Cargo package has no target graph"))?;
        if registry.is_none() || !external {
            for target in targets {
                captured_metadata_path(image, root, &target["src_path"])?;
            }
        }
    }
    if let Some((registry, home)) = registry {
        registry.verify_git_checkouts(home, packages, control)?;
    }
    // A virtual workspace manifest is not itself a package but is an exact
    // captured Cargo input and must be the metadata workspace's manifest.
    require(
        selected || workspace.join("Cargo.toml") == root.join(manifest),
        "Cargo metadata did not resolve the selected manifest",
    )?;
    for field in ["workspace_members", "workspace_default_members"] {
        let members = value[field]
            .as_array()
            .ok_or_else(|| invalid("Cargo workspace members missing"))?;
        for member in members {
            require(
                member.as_str().is_some_and(|id| ids.contains(id)),
                "Cargo workspace contains an unresolved package",
            )?;
        }
    }
    Ok(ids)
}

fn validate_metadata_controlled(
    image: &SealedSourceSnapshot,
    root: &Path,
    manifest: &str,
    value: &Value,
    vendor: Option<&VendoredSources>,
    registry: Option<(&RegistryCache, &Path)>,
    control: &PreparationControl<'_>,
) -> io::Result<()> {
    let ids = validate_metadata_packages_controlled(
        image, root, manifest, value, vendor, registry, control,
    )?;
    let nodes = value["resolve"]["nodes"]
        .as_array()
        .ok_or_else(|| invalid("Cargo dependency resolution missing"))?;
    let mut resolved = BTreeSet::new();
    for node in nodes {
        control.checkpoint()?;
        let id = node["id"]
            .as_str()
            .ok_or_else(|| invalid("Cargo resolve node missing identity"))?;
        require(
            ids.contains(id) && resolved.insert(id),
            "unknown or duplicate Cargo resolve node",
        )?;
        let dependencies = node["dependencies"]
            .as_array()
            .ok_or_else(|| invalid("Cargo dependencies missing"))?;
        for dependency in dependencies {
            require(
                dependency.as_str().is_some_and(|id| ids.contains(id)),
                "Cargo graph has an unresolved dependency",
            )?;
        }
    }
    require(resolved == ids, "Cargo package graph is incomplete")
}

#[cfg(test)]
fn verify_planning_bytes(
    image: &SealedSourceSnapshot,
    root: &Path,
    files: &[String],
) -> io::Result<()> {
    verify_planning_bytes_controlled(image, root, files, &PreparationControl::uncontrolled())
}

fn verify_planning_bytes_controlled(
    image: &SealedSourceSnapshot,
    root: &Path,
    files: &[String],
    control: &PreparationControl<'_>,
) -> io::Result<()> {
    for path in files {
        control.checkpoint()?;
        let original = image
            .file_bytes("workspace", path)
            .ok_or_else(|| invalid("missing retained source bytes"))?;
        let local = root.join(path);
        let metadata = fs::symlink_metadata(&local)?;
        require(
            metadata.is_file() && metadata.len() == original.len() as u64,
            "Cargo planning changed a captured input",
        )?;
        let bytes = control.read_bounded(File::open(local)?, original.len() as u64 + 1)?;
        require(
            bytes == original,
            "Cargo planning changed captured source/manifest/lock bytes",
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_sandbox::snapshot_capture::capture_sealed_source;
    use serde_json::json;

    #[test]
    fn captured_compiler_config_preserves_common_flags_and_cargo_target_selectors() {
        for text in [
            "[build]\nrustflags=['-Z','threads=4']\nrustdocflags=['-Dwarnings']\n[llvm-cov]\nexclude=['*/tests/*','*/benches/*','*/examples/*']\n",
            "[build]\nrustflags='--cfg rabs_fixture -Copt-level=2 --deny=warnings'\n",
            "[build]\nrustflags=['--cfg', 'label=\"two words\"', '--check-cfg=cfg(label, values(\"two words\"))']\n",
            "[target.x86_64-unknown-linux-gnu]\nrustflags=['-C','panic=abort']\n[target.'cfg(unix)']\nrustflags=['--cfg=on_unix', '-Zthreads=4']\n",
            "[build]\nrustflags=[]\nrustdocflags=''\n",
        ] {
            let value: toml::Value = toml::from_str(text).unwrap();
            let original = value.clone();
            validate_cargo_config(&value, Path::new(""), false).unwrap();
            assert_eq!(value, original, "validation must not rewrite Cargo intent");
        }
    }

    #[test]
    fn captured_profiles_preserve_inheritance_and_package_and_build_overrides() {
        let value: toml::Value = toml::from_str(
            r#"
                [profile.dev]
                debug = "line-tables-only"
                incremental = true
                [profile.ci]
                inherits = "release"
                opt-level = 2
                debug = 1
                split-debuginfo = "off"
                strip = "debuginfo"
                debug-assertions = true
                overflow-checks = false
                lto = "thin"
                panic = "unwind"
                incremental = false
                codegen-units = 1
                rpath = false
                [profile.ci.build-override]
                opt-level = 0
                debug = false
                debug-assertions = true
                incremental = true
                [profile.ci.package."*"]
                opt-level = "s"
                [profile.ci.package."some-crate:2.1.0"]
                opt-level = "z"
                debug = "full"
                strip = true
                incremental = false
                [profile.release-lto]
                inherits = "ci"
                lto = true
                [profile.1stage]
                lto = "off"
            "#,
        )
        .unwrap();
        let original = value.clone();
        for vendor in [false, true] {
            validate_cargo_config(&value, Path::new("app"), vendor).unwrap();
        }
        assert_eq!(
            value, original,
            "Cargo must own profile merging and selection"
        );
        let profiles: std::collections::BTreeMap<_, _> = (0..64)
            .map(|index| (format!("p{index}"), json!({"debug":false})))
            .collect();
        let value = toml::Value::try_from(json!({"profile":profiles})).unwrap();
        validate_cargo_config(&value, Path::new(""), false).unwrap();
        let value = toml::Value::try_from(json!({"profile":{"p".repeat(64):{}}})).unwrap();
        validate_cargo_config(&value, Path::new(""), false).unwrap();
    }

    #[test]
    fn captured_profiles_reject_unbounded_names_types_and_execution_controls() {
        for text in [
            "profile='bad'",
            "[profile]\nci='bad'",
            "[profile.ci]\ninherits='../release'",
            "[profile.ci]\ninherits=1",
            "[profile.ci]\nopt-level=4",
            "[profile.ci]\nopt-level='3'",
            "[profile.ci]\ndebug=3",
            "[profile.ci]\ndebug='unknown'",
            "[profile.ci]\nsplit-debuginfo=true",
            "[profile.ci]\nstrip='outside'",
            "[profile.ci]\ndebug-assertions='false'",
            "[profile.ci]\noverflow-checks=0",
            "[profile.ci]\nlto='plugin'",
            "[profile.ci]\npanic='outside'",
            "[profile.ci]\ncodegen-units=0",
            "[profile.ci]\ncodegen-units=4097",
            "[profile.ci]\ncodegen-units=1.0",
            "[profile.ci]\nrpath='outside'",
            "[profile.ci]\nincremental='true'",
            "[profile.ci]\nincremental=1",
            "[profile.ci]\nincremental='/outside/cache'",
            "[profile.ci]\ndir-name='../outside'",
            "[profile.ci]\ncodegen-backend='/outside/backend.so'",
            "[profile.ci]\nrustflags=['--sysroot=/outside']",
            "[profile.ci]\ntrim-paths='all'",
            "[profile.ci]\nbuild-override=false",
            "[profile.ci]\npackage=['some-crate']",
            "[profile.ci.package]\nsome-crate='bad'",
            "[profile.ci.package.some-crate]\ninherits='release'",
            "[profile.ci.package.some-crate]\npackage={nested={opt-level=1}}",
            "[profile.ci.package.some-crate]\nbuild-override={opt-level=1}",
            "[profile.ci.build-override]\nlto=true",
            "[profile.ci.build-override]\npanic='abort'",
            "[profile.ci.build-override]\nrpath=true",
            "[profile.ci.build-override]\nincremental={enabled=true}",
        ] {
            let value: toml::Value = toml::from_str(text).unwrap();
            assert!(
                validate_cargo_config(&value, Path::new(""), false).is_err(),
                "{text}"
            );
        }
        for name in ["", "_ci", "../ci", "ci/x", "ci\\x", "ci x", "ci\n", "ci雪"] {
            let value = toml::Value::try_from(json!({"profile":{name:{}}})).unwrap();
            assert!(
                validate_cargo_config(&value, Path::new(""), false).is_err(),
                "{name:?}"
            );
        }
        let profiles: std::collections::BTreeMap<_, _> = (0..65)
            .map(|index| (format!("p{index}"), json!({})))
            .collect();
        let packages: std::collections::BTreeMap<_, _> = (0..129)
            .map(|index| (format!("crate{index}"), json!({})))
            .collect();
        for value in [
            json!({"profile":{"p".repeat(65):{}}}),
            json!({"profile":profiles}),
            json!({"profile":{"ci":{"package":packages}}}),
            json!({"profile":{"ci":{"package":{"":{}}}}}),
            json!({"profile":{"ci":{"package":{"x".repeat(257):{}}}}}),
            json!({"profile":{"ci":{"package":{"a\nb":{}}}}}),
        ] {
            let value = toml::Value::try_from(value).unwrap();
            assert!(validate_cargo_config(&value, Path::new(""), false).is_err());
        }
    }

    #[test]
    fn captured_codegen_accepts_bounded_cpu_features_and_scalar_platform_settings() {
        for value in [
            "target-cpu=generic",
            "target-cpu=native",
            "target-cpu=x86-64-v3",
            "target-cpu=cortex-a76",
            "target-feature=+sse4.2,-avx2,+crt-static",
            "target-feature=+neon,-neon,+neon",
            "code-model=small",
            "code-model=large",
            "relocation-model=pic",
            "relocation-model=static",
            "relocation-model=default",
            "split-debuginfo=packed",
            "split-debuginfo=unpacked",
            "split-debuginfo=off",
            "force-unwind-tables=yes",
            "force-unwind-tables=false",
        ] {
            let flags = toml::Value::Array(vec!["-C".into(), value.into()]);
            validate_compiler_flags(&flags).unwrap();
        }
        for value in [
            "target-cpu=",
            "target-cpu=/outside",
            "target-cpu=../outside",
            "target-cpu=@response",
            "target-cpu=x86;command",
            "target-cpu=x86 native",
            "target-feature=",
            "target-feature=sse4.2",
            "target-feature=+",
            "target-feature=+sse4.2,",
            "target-feature=,+sse4.2",
            "target-feature=++neon",
            "target-feature=+avx2,-@outside",
            "target-feature=+avx2,-feature/value",
            "code-model=outside",
            "relocation-model=/outside",
            "split-debuginfo=yes",
            "force-unwind-tables=1",
        ] {
            let flags = toml::Value::Array(vec!["-C".into(), value.into()]);
            assert!(validate_compiler_flags(&flags).is_err(), "{value}");
        }
        for value in [
            format!("target-cpu={}", "x".repeat(129)),
            format!("target-feature=+{}", "x".repeat(129)),
            format!("target-feature={}", vec!["+neon"; 129].join(",")),
        ] {
            assert!(validate_scalar_codegen(&value).is_err());
        }
    }

    #[test]
    fn captured_environment_preserves_cargo_defaults_force_and_relative_values() {
        let value: toml::Value = toml::from_str(
            r#"
                [env]
                APP_VERSION = "1.2.3"
                EMPTY = ""
                LABEL = { value = "two words\n雪", force = true }
                DEFAULT = { value = "fallback", force = false, relative = false }
                ASSET = { value = "../shared/data.txt", relative = true }
                ROOT = { value = "", relative = true }
            "#,
        )
        .unwrap();
        let original = value.clone();
        for vendor in [false, true] {
            validate_cargo_config(&value, Path::new("app"), vendor).unwrap();
        }
        assert_eq!(
            value, original,
            "Cargo must receive the original config bytes"
        );
        assert!(validate_cargo_config(&value, Path::new(""), false).is_err());
    }

    #[test]
    fn captured_environment_cannot_escape_its_config_origin_or_override_controls() {
        for path in [
            "../outside",
            "a/../../outside",
            "/outside",
            "C:/outside",
            "a\\b",
            "a\n",
        ] {
            let value = toml::Value::try_from(json!({
                "env": {"APP_PATH": {"value":path,"relative":true}}
            }))
            .unwrap();
            assert!(validate_cargo_config(&value, Path::new(""), false).is_err());
        }
        for name in [
            "PATH",
            "HOME",
            "TMPDIR",
            "LANG",
            "LC_ALL",
            "TZ",
            "MAKEFLAGS",
            "MFLAGS",
            "NUM_JOBS",
            "CARGO",
            "RUSTC",
            "RUSTDOC",
            "RUSTFLAGS",
            "RUSTDOCFLAGS",
            "GLIBC_TUNABLES",
            "CARGO_TARGET_DIR",
            "CARGO_ENCODED_RUSTFLAGS",
            "RUSTUP_HOME",
            "RUSTC_WRAPPER",
            "RUSTDOCFLAGS",
            "CLIPPY_ARGS",
            "RABS_BUILD_DEPTH",
            "RCH_BYPASS",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "GIT_CONFIG_COUNT",
            "GIT_SSH_COMMAND",
        ] {
            for setting in [
                json!("private-value-must-not-appear"),
                json!({"value":"private-value-must-not-appear","force":true}),
            ] {
                let value = toml::Value::try_from(json!({"env":{name:setting}})).unwrap();
                let error = validate_cargo_config(&value, Path::new(""), false).unwrap_err();
                assert!(!error.to_string().contains("private-value-must-not-appear"));
            }
        }
    }

    #[test]
    fn captured_environment_rejects_malformed_or_unbounded_values() {
        for text in [
            "env='bad'",
            "[env]\nAPP=3",
            "[env]\nAPP={force=true}",
            "[env]\nAPP={value=3}",
            "[env]\nAPP={value='ok',force='true'}",
            "[env]\nAPP={value='ok',relative=1}",
            "[env]\nAPP={value='ok',unknown=true}",
            "[env]\n'bad-name'='ok'",
            "[env]\n'1APP'='ok'",
            "[env]\n''='ok'",
            "[env]\nAPP='\u{0}'",
        ] {
            // TOML itself rejects NUL; the native environment validator also
            // rejects it when a typed value is constructed directly below.
            if let Ok(value) = toml::from_str(text) {
                assert!(validate_cargo_config(&value, Path::new(""), false).is_err());
            }
        }
        for entries in [
            json!({"APP":"\u{0}"}),
            json!({"APP":"x".repeat(64 * 1024 + 1)}),
            json!({"ONE":"x".repeat(64 * 1024),"TWO":"y".repeat(64 * 1024)}),
            json!({"APP":{"value":"x".repeat(4096),"relative":true}}),
            json!({"x".repeat(257):"value"}),
        ] {
            let value = toml::Value::try_from(json!({"env":entries})).unwrap();
            assert!(validate_cargo_config(&value, Path::new(""), false).is_err());
        }
        let entries: std::collections::BTreeMap<_, _> = (0..257)
            .map(|index| (format!("APP_{index}"), "value"))
            .collect();
        let value = toml::Value::try_from(json!({"env":entries})).unwrap();
        assert!(validate_cargo_config(&value, Path::new(""), false).is_err());
    }

    #[test]
    fn compiler_flag_strings_follow_cargo_whitespace_not_shell_quoting() {
        let value = toml::Value::String("--cfg 'label=two words'".into());
        assert_eq!(
            compiler_flag_arguments(&value).unwrap(),
            ["--cfg", "'label=two", "words'"]
        );
        assert!(validate_compiler_flags(&value).is_err());
        let value = toml::Value::Array(vec![
            toml::Value::String("--cfg".into()),
            toml::Value::String("label=\"two words\"".into()),
        ]);
        validate_compiler_flags(&value).unwrap();
        assert_eq!(
            compiler_flag_arguments(&value).unwrap()[1],
            "label=\"two words\""
        );
    }

    #[test]
    fn captured_config_cannot_replace_tools_inputs_outputs_or_execution_policy() {
        for text in [
            "[build]\nrustc='outside-rustc'",
            "[build]\nrustc-wrapper='outside-wrapper'",
            "[build]\nrustc-workspace-wrapper='outside-wrapper'",
            "[build]\nrustdoc='outside-rustdoc'",
            "[build]\ntarget-dir='../outside'",
            "[build]\nbuild-dir='../outside'",
            "[build]\ntarget='../outside.json'",
            "[build]\njobs=999",
            "[build]\nincremental=true",
            "[env]\nRUSTC_WRAPPER={value='outside',force=true}",
            "[alias]\nbuild='!outside'",
            "[unstable]\nbuild-std=true",
            "[source.crates-io]\nreplace-with='outside'",
            "[registries.other]\nindex='file:///outside'",
            "[target.x86_64-unknown-linux-gnu]\nlinker='outside-linker'",
            "[target.'cfg(unix)']\nrunner=['outside-runner']",
            "[target.x86_64-unknown-linux-gnu.native]\nrustc-link-search=['/outside']",
            "[target.'../outside.json']\nrustflags=['-Dwarnings']",
            "[llvm-cov]\nunknown-command='outside'",
        ] {
            let value: toml::Value = toml::from_str(text).unwrap();
            assert!(
                validate_cargo_config(&value, Path::new(""), false).is_err(),
                "{text}"
            );
        }
    }

    #[test]
    fn captured_flags_refuse_path_effects_response_files_and_unmodeled_modes() {
        for flags in [
            vec!["@/outside/flags"],
            vec!["--sysroot", "/outside"],
            vec!["-L", "native=/outside"],
            vec!["--extern=dep=/outside/libdep.rmeta"],
            vec!["--out-dir=/outside"],
            vec!["--emit=metadata=/outside/result"],
            vec!["--error-format=human"],
            vec!["-Clinker=/outside/linker"],
            vec!["-Clink-arg=@/outside/response"],
            vec!["-Cincremental=/outside"],
            vec!["-Csave-temps=yes"],
            vec!["-Cextra-filename=owned"],
            vec!["-Cllvm-args=-load=/outside/plugin.so"],
            vec!["-Zcodegen-backend=/outside/backend.so"],
            vec!["-Zunstable-options"],
            vec!["-Zthreads"],
            vec!["-Zthreads=0"],
            vec!["-Zthreads=4097"],
            vec!["-Zthreads=4294967296"],
            vec!["--cfg", "--sysroot=/outside"],
            vec!["-C"],
            vec!["-D", "@/outside"],
            vec!["--cfg", "contains\nnewline"],
            vec!["--unknown=value"],
        ] {
            let value = toml::Value::Array(flags.iter().map(|flag| (*flag).into()).collect());
            assert!(validate_compiler_flags(&value).is_err(), "{flags:?}");
        }
        for flags in [
            vec!["-g", "-O", "-Coverflow-checks=yes", "-Cdebug-assertions=no"],
            vec!["-C", "codegen-units=1", "--codegen=embed-bitcode=false"],
            vec![
                "-Cdebuginfo=line-tables-only",
                "-Cstrip=symbols",
                "-Clto=thin",
            ],
            vec!["-Adead_code", "--warn=clippy::all", "-F", "unsafe-code"],
        ] {
            let value = toml::Value::Array(flags.iter().map(|flag| (*flag).into()).collect());
            validate_compiler_flags(&value).unwrap();
        }
    }

    #[test]
    fn captured_config_rejects_wrong_types_and_excessive_flag_payloads() {
        for text in [
            "build='bad'",
            "[build]\nrustflags=7",
            "[build]\nrustflags=['--cfg',true]",
            "[target]\nx86_64-unknown-linux-gnu='bad'",
            "[llvm-cov]\nexclude='not-an-array'",
            "[llvm-cov]\nexclude=[42]",
        ] {
            assert!(
                validate_cargo_config(&toml::from_str(text).unwrap(), Path::new(""), false)
                    .is_err(),
                "{text}"
            );
        }
        for value in [
            toml::Value::String(" ".repeat(16 * 1024 + 1)),
            toml::Value::Array(vec![toml::Value::String("-g".into()); 257]),
            toml::Value::Array(vec![toml::Value::String("--cfg=long".repeat(4096))]),
        ] {
            assert!(validate_compiler_flags(&value).is_err());
        }
    }

    #[test]
    fn declaration_and_manifest_paths_cannot_escape_the_approved_anchor() {
        for manifest in [
            "/Cargo.toml",
            "../Cargo.toml",
            "x/../Cargo.toml",
            "x//Cargo.toml",
            "x\\Cargo.toml",
            "src/lib.rs",
            "",
        ] {
            assert!(
                CargoSource::parse(&json!({"manifest":manifest})).is_err(),
                "{manifest}"
            );
        }
        assert!(CargoSource::parse(&json!({"manifest":"Cargo.toml", "unknown":true})).is_err());
        assert_eq!(
            contained_relative(Path::new("app"), "../dep").unwrap(),
            PathBuf::from("dep")
        );
        assert!(contained_relative(Path::new("app"), "../../outside").is_err());
        assert!(contained_relative(Path::new("app"), "/outside").is_err());
        let manifest: toml::Value = toml::from_str(
            "[target.'cfg(windows)'.build-dependencies]\nx = { path = \"../../outside\" }\n",
        )
        .unwrap();
        assert!(validate_manifest_paths(Path::new("app"), &manifest, None, false).is_err());
        for declaration in [
            "[dependencies]\nx = { git = 'file:///outside/repository' }",
            "[workspace.dependencies]\nx = { registry = 'outside' }",
            "[target.'cfg(windows)'.dev-dependencies]\nx = { git = 'file:///outside', path = '../local' }",
            "[patch.crates-io]\nx = { git = 'file:///outside' }",
            "[replace]\n'x:0.1.0' = { git = 'file:///outside' }",
            "[package]\nbuild = ['../../outside.rs']",
            "[package]\nforced-target = '../../outside.json'",
            "[package]\ndefault-target = 'custom.json'",
        ] {
            let manifest: toml::Value = toml::from_str(declaration).unwrap();
            assert!(
                validate_manifest_paths(Path::new("app"), &manifest, None, false).is_err(),
                "{declaration}"
            );
        }
        let metadata: toml::Value = toml::from_str("[package.metadata.example]\npath = '/not-a-Cargo-path'\ngit = 'file:///not-a-dependency'\n").unwrap();
        validate_manifest_paths(Path::new("app"), &metadata, None, false).unwrap();
        let target: toml::Value =
            toml::from_str("[package]\nforced-target = 'x86_64-unknown-linux-gnu'\n").unwrap();
        validate_manifest_paths(Path::new("app"), &target, None, false).unwrap();
    }

    #[test]
    fn retained_manifest_and_lock_validation_detects_post_capture_mutation() {
        let original = tempfile::tempdir().unwrap();
        fs::write(
            original.path().join("Cargo.toml"),
            "[package]\nname='fixture'\nversion='0.1.0'\n",
        )
        .unwrap();
        fs::write(original.path().join("Cargo.lock"), "version = 4\n").unwrap();
        let image = capture_sealed_source(
            &[("workspace".into(), original.path().to_owned())],
            false,
            2,
            1024,
        )
        .unwrap();
        let files = validate_capture(&image, "Cargo.toml", None, false).unwrap();
        let copy = tempfile::tempdir().unwrap();
        image.materialize_into(&copy.path().join("image")).unwrap();
        let root = copy.path().join("image/workspace");
        verify_planning_bytes(&image, &root, &files).unwrap();
        fs::write(root.join("Cargo.lock"), "version = 3\n").unwrap();
        assert!(verify_planning_bytes(&image, &root, &files).is_err());
        fs::write(
            original.path().join("Cargo.toml"),
            "changed original after capture",
        )
        .unwrap();
        assert!(
            image
                .file_bytes("workspace", "Cargo.toml")
                .unwrap()
                .starts_with(b"[package]")
        );
    }

    #[test]
    fn metadata_subprocess_deadline_and_output_bounds_kill_and_reap() {
        let scratch = tempfile::tempdir().unwrap();
        let group_path = scratch.path().join("owned-group");
        let mut timeout = Command::new("/bin/sh");
        timeout
            .args([
                "-c",
                "printf '%s' \"$$\" > \"$1\"; sleep 30 & wait",
                "fixture",
            ])
            .arg(&group_path);
        let started = Instant::now();
        let error =
            bounded_command(timeout, scratch.path(), Duration::from_millis(50), 1024).unwrap_err();
        assert!(error.to_string().contains("runtime bound"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));
        let group: u32 = fs::read_to_string(&group_path).unwrap().parse().unwrap();
        assert!(
            rabs_asupersync::process_groups::members_from_proc(group)
                .expect("complete census")
                .is_empty(),
            "timed-out Cargo probe must leave no live descendants"
        );
        let mut output = Command::new("/bin/sh");
        output.args([
            "-c",
            "while :; do printf 'excessive-output-output-output'; done",
        ]);
        let error =
            bounded_command(output, scratch.path(), Duration::from_secs(5), 1024).unwrap_err();
        assert!(error.to_string().contains("output bound"), "{error}");
        let mut valid = Command::new("/bin/sh");
        valid.args(["-c", "printf '%s' bounded"]);
        assert_eq!(
            bounded_command(valid, scratch.path(), Duration::from_secs(5), 1024).unwrap(),
            b"bounded"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cancelled_planning_process_drains_descendants_before_releasing_root() {
        use std::cell::Cell;
        use std::rc::Rc;

        struct Admission {
            held: Rc<Cell<bool>>,
            drained_at_release: Rc<Cell<bool>>,
            group_path: PathBuf,
        }
        impl Drop for Admission {
            fn drop(&mut self) {
                let group = fs::read_to_string(&self.group_path)
                    .ok()
                    .and_then(|text| text.parse::<u32>().ok());
                self.drained_at_release.set(group.is_some_and(|group| {
                    rabs_asupersync::process_groups::members_from_proc(group)
                        .expect("complete census")
                        .is_empty()
                }));
                self.held.set(false);
            }
        }

        // Check both cancellation with a live leader and successful leader exit
        // with a still-live descendant. Neither may return capacity early.
        for cancel in [true, false] {
            let scratch = tempfile::tempdir().unwrap();
            let group_path = scratch.path().join("group");
            let held = Rc::new(Cell::new(false));
            let drained_at_release = Rc::new(Cell::new(false));
            let acquisitions = Cell::new(0);
            let stopped = || {
                cancel
                    && fs::read_to_string(&group_path)
                        .ok()
                        .is_some_and(|text| text.parse::<u32>().is_ok())
            };
            let acquire = |timeout| {
                assert_eq!(timeout, Duration::from_secs(10));
                assert!(!held.replace(true), "one planning root per process");
                acquisitions.set(acquisitions.get() + 1);
                Ok(PreparationRootGuard::new(Admission {
                    held: Rc::clone(&held),
                    drained_at_release: Rc::clone(&drained_at_release),
                    group_path: group_path.clone(),
                }))
            };
            let control = PreparationControl::new(&stopped, Some(&acquire));
            let mut command = Command::new("/bin/sh");
            command
                .args([
                    "-c",
                    if cancel {
                        "trap '' TERM; /bin/sleep 30 & printf '%s' \"$$\" > \"$1\"; wait"
                    } else {
                        "/bin/sleep 30 & printf '%s' \"$$\" > \"$1\"; printf complete"
                    },
                    "fixture",
                ])
                .arg(&group_path);
            let started = Instant::now();
            let result = bounded_command_controlled(
                command,
                scratch.path(),
                Duration::from_secs(10),
                1024,
                &control,
            );
            if cancel {
                let error = result.unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::Interrupted, "{error}");
                assert!(
                    !error
                        .get_ref()
                        .is_some_and(|inner| inner.is::<UnconfirmedCleanup>()),
                    "a verified empty process group must remain an ordinary cancellation"
                );
            } else {
                assert_eq!(result.unwrap(), b"complete");
            }
            assert!(started.elapsed() < Duration::from_secs(5));
            assert_eq!(acquisitions.get(), 1);
            assert!(!held.get());
            assert!(
                drained_at_release.get(),
                "root released with live descendants"
            );
        }
    }

    #[cfg(target_os = "linux")]
    fn standalone_planning_case(mode: &str, scratch: &Path) {
        use crate::coord::canonical_local::OperationCancellation;
        use rustix::process::{Signal, getpid, kill_process};
        use std::sync::atomic::Ordering;

        let cancellation = OperationCancellation::start().unwrap();
        let cancelled = || cancellation.stopped.load(Ordering::Acquire);
        let control = PreparationControl::new(&cancelled, None);
        let group_path = scratch.join("planning-group");
        let signal = match mode {
            "interrupt" => Some(Signal::INT),
            "terminate" => Some(Signal::TERM),
            "success" => None,
            _ => panic!("unknown isolated planning case"),
        };
        let sender = signal.map(|signal| {
            let group_path = group_path.clone();
            std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(3);
                while !fs::read_to_string(&group_path)
                    .ok()
                    .is_some_and(|text| text.parse::<u32>().is_ok())
                {
                    assert!(Instant::now() < deadline, "planning child did not start");
                    std::thread::sleep(Duration::from_millis(2));
                }
                // Deliver to the isolated caller, not to its separate planning
                // group. Only the command's cancellation bridge can drain it.
                kill_process(getpid(), signal).unwrap();
            })
        });
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                if signal.is_some() {
                    "trap '' TERM; /bin/sleep 5 & printf '%s' \"$$\" > \"$1\"; wait"
                } else {
                    "/bin/sleep 5 & printf '%s' \"$$\" > \"$1\"; printf captured"
                },
                "fixture",
            ])
            .arg(&group_path);
        let started = Instant::now();
        let result =
            bounded_command_controlled(command, scratch, Duration::from_secs(5), 1024, &control);
        if let Some(sender) = sender {
            sender.join().unwrap();
            let error = result.unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Interrupted, "{error}");
            assert!(cancelled(), "signal must reach the original operation flag");
            assert_eq!(
                control.checkpoint().unwrap_err().kind(),
                io::ErrorKind::Interrupted
            );
        } else {
            assert_eq!(result.unwrap(), b"captured");
            assert!(
                !cancelled(),
                "normal planning completion cannot cancel delivery"
            );
            control.checkpoint().unwrap();
        }
        assert!(started.elapsed() < Duration::from_secs(3));
        let group: u32 = fs::read_to_string(group_path).unwrap().parse().unwrap();
        assert!(
            rabs_asupersync::process_groups::members_from_proc(group)
                .expect("complete census")
                .is_empty(),
            "standalone planning must drain its independent process group"
        );
    }

    #[cfg(target_os = "linux")]
    fn isolated_standalone_planning(test: &str, modes: &[&str]) {
        if let Some(mode) = std::env::var_os("RABS_TEST_LOCAL_PLANNING_CASE") {
            let scratch = std::env::var_os("RABS_TEST_LOCAL_PLANNING_ROOT").unwrap();
            standalone_planning_case(mode.to_str().unwrap(), Path::new(&scratch));
            return;
        }
        for mode in modes {
            let scratch = tempfile::tempdir().unwrap().keep();
            let mut isolated = Command::new(std::env::current_exe().unwrap());
            isolated
                .args(["--exact", test, "--nocapture"])
                .env("RABS_TEST_LOCAL_PLANNING_CASE", mode)
                .env("RABS_TEST_LOCAL_PLANNING_ROOT", &scratch);
            let result = bounded_command(isolated, &scratch, Duration::from_secs(8), 64 * 1024);
            // A finite fixture also closes itself if a missing signal bridge
            // kills the isolated caller before its own drain can run. Do not
            // signal a numeric group after that caller has been reaped.
            if result.is_err()
                && let Some(group) = fs::read_to_string(scratch.join("planning-group"))
                    .ok()
                    .and_then(|text| text.parse::<u32>().ok())
            {
                let deadline = Instant::now() + Duration::from_secs(6);
                while !rabs_asupersync::process_groups::members_from_proc(group)
                    .expect("complete census")
                    .is_empty()
                {
                    assert!(
                        Instant::now() < deadline,
                        "finite planning fixture remained live"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            result.unwrap_or_else(|error| panic!("isolated {mode} planning failed: {error}"));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn standalone_planning_signals_cancel_and_drain_before_runtime_start() {
        isolated_standalone_planning(
            "coord::source_delivery::preparation::cargo::tests::standalone_planning_signals_cancel_and_drain_before_runtime_start",
            &["interrupt", "terminate"],
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn standalone_planning_success_preserves_uncancelled_delivery() {
        isolated_standalone_planning(
            "coord::source_delivery::preparation::cargo::tests::standalone_planning_success_preserves_uncancelled_delivery",
            &["success"],
        );
    }

    #[test]
    fn planning_spawn_failure_retains_root_and_blocks_replacement() {
        use std::cell::Cell;
        use std::rc::Rc;

        struct Admission {
            held: Rc<Cell<bool>>,
            released: Rc<Cell<usize>>,
        }
        impl Drop for Admission {
            fn drop(&mut self) {
                self.held.set(false);
                self.released.set(self.released.get() + 1);
            }
        }

        let scratch = tempfile::tempdir().unwrap();
        let held = Rc::new(Cell::new(false));
        let released = Rc::new(Cell::new(0));
        let attempts = Cell::new(0);
        let acquired = Cell::new(0);
        let stopped = || false;
        let acquire = |timeout| {
            assert_eq!(timeout, Duration::from_secs(1));
            attempts.set(attempts.get() + 1);
            if held.get() {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "prior planning root remains unresolved",
                ));
            }
            held.set(true);
            acquired.set(acquired.get() + 1);
            Ok(PreparationRootGuard::new(Admission {
                held: Rc::clone(&held),
                released: Rc::clone(&released),
            }))
        };
        let control = PreparationControl::new(&stopped, Some(&acquire));
        let missing = scratch.path().join("missing-cargo-executable");
        let result = bounded_command_controlled(
            Command::new(&missing),
            scratch.path(),
            Duration::from_secs(1),
            1024,
            &control,
        );
        let error = result.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(
            error
                .get_ref()
                .is_some_and(|inner| inner.is::<UnconfirmedCleanup>()),
            "unverified spawn cleanup must survive native cancellation classification"
        );
        assert_eq!(attempts.get(), 1);
        assert_eq!(acquired.get(), 1);
        assert!(held.get(), "spawn failure refunded unresolved ownership");
        assert_eq!(released.get(), 0);

        let marker = scratch.path().join("replacement-must-not-start");
        let mut replacement = Command::new("/bin/sh");
        replacement
            .args(["-c", "printf started > \"$1\"", "fixture"])
            .arg(&marker);
        let error = bounded_command_controlled(
            replacement,
            scratch.path(),
            Duration::from_secs(1),
            1024,
            &control,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(attempts.get(), 2);
        assert_eq!(acquired.get(), 1);
        assert!(held.get());
        assert_eq!(released.get(), 0);
        assert!(!marker.exists());
    }

    #[test]
    fn cancellation_while_waiting_for_root_admission_never_spawns_planning_work() {
        use std::cell::Cell;
        use std::rc::Rc;

        struct Admission(Rc<Cell<bool>>);
        impl Drop for Admission {
            fn drop(&mut self) {
                self.0.set(true);
            }
        }

        let scratch = tempfile::tempdir().unwrap();
        let marker = scratch.path().join("must-not-start");
        let cancelled = Cell::new(false);
        let released = Rc::new(Cell::new(false));
        let stopped = || cancelled.get();
        let acquire = |_| {
            cancelled.set(true);
            Ok(PreparationRootGuard::new(Admission(Rc::clone(&released))))
        };
        let control = PreparationControl::new(&stopped, Some(&acquire));
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "printf started > \"$1\"", "fixture"])
            .arg(&marker);
        let error = bounded_command_controlled(
            command,
            scratch.path(),
            Duration::from_secs(5),
            1024,
            &control,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert!(
            released.get(),
            "cancelled admission must return its unused root"
        );
        assert!(
            !marker.exists(),
            "cancelled planning work must never be spawned"
        );
    }

    #[test]
    fn metadata_deadline_survives_missing_kill_in_supervisor_path() {
        let scratch = tempfile::tempdir().unwrap();
        if std::env::var_os("RABS_TEST_CARGO_MISSING_KILL").is_some() {
            let group_path = scratch.path().join("owned-group");
            let mut sleeper = Command::new("/bin/sh");
            sleeper
                .args([
                    "-c",
                    "printf '%s' \"$$\" > \"$1\"; /bin/sleep 30 & wait",
                    "fixture",
                ])
                .arg(&group_path);
            let started = Instant::now();
            let error = bounded_command(sleeper, scratch.path(), Duration::from_millis(50), 1024)
                .unwrap_err();
            assert!(error.to_string().contains("runtime bound"), "{error}");
            assert!(started.elapsed() < Duration::from_secs(5));
            let group: u32 = fs::read_to_string(group_path).unwrap().parse().unwrap();
            assert!(
                rabs_asupersync::process_groups::members_from_proc(group)
                    .expect("complete census")
                    .is_empty(),
                "missing-PATH signal fallback must also kill compiler descendants"
            );
            return;
        }
        // Isolate the supervisor environment in a subprocess, avoiding global
        // environment mutation and interference with concurrently running tests.
        let mut isolated = Command::new(std::env::current_exe().unwrap());
        isolated.args(["--exact", "coord::source_delivery::preparation::cargo::tests::metadata_deadline_survives_missing_kill_in_supervisor_path", "--nocapture"])
            .env("RABS_TEST_CARGO_MISSING_KILL", "1").env("PATH", "/rabs-no-signal-helpers");
        let output =
            bounded_command(isolated, scratch.path(), Duration::from_secs(5), 64 * 1024).unwrap();
        assert!(
            String::from_utf8_lossy(&output).contains("1 passed; 0 failed"),
            "isolated supervisor regression must run exactly its named test, not pass an empty selection"
        );
    }

    #[test]
    fn symlinked_planning_directory_cannot_hide_ambient_workspace_configuration() {
        let fixture = tempfile::tempdir().unwrap();
        let real = fixture.path().join("real-parent");
        fs::create_dir_all(real.join("planning")).unwrap();
        fs::write(real.join("Cargo.toml"), "[workspace]\n").unwrap();
        let alias = fixture.path().join("tmp-alias");
        std::os::unix::fs::symlink(real.join("planning"), &alias).unwrap();
        assert!(reject_ancestor_configuration(&alias).is_err());
    }
}
