//! Remote Compilation Verification via SSH.
//!
//! This module provides infrastructure for verifying that remote compilation
//! actually works correctly by:
//! 1. Applying a test change to make the binary unique
//! 2. Building locally for a reference hash
//! 3. Syncing source to worker via rsync
//! 4. Building on the remote worker
//! 5. Syncing artifacts back
//! 6. Comparing binary hashes to verify correctness

use crate::binary_hash::{
    BinaryHashResult, CanaryVerdict, classify_returned_canary, compute_binary_hash,
};
use crate::gc_roots::{
    RCH_CARGO_HOME_BASE_VAR, remote_cargo_home_base_prelude, remote_cargo_home_expr,
};
use crate::mock::{self, MockConfig, MockRsync, MockRsyncConfig, MockSshClient};
use crate::rsync_flavor::{RsyncFlavor, configure_rsync_remote_args, resolve_rsync_cached};
use crate::ssh::{OwnedProcessGroup, SshClient, SshOptions};
use crate::test_change::{TestChangeGuard, TestCodeChange};
use crate::types::WorkerConfig;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use shell_escape::escape;
use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tracing::{debug, info, warn};
use uuid::Uuid;

/// Result of a remote compilation verification test.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    /// Whether the verification succeeded (hashes match).
    pub success: bool,
    /// Hash result from local build.
    pub local_hash: BinaryHashResult,
    /// Hash result from remote build.
    pub remote_hash: BinaryHashResult,
    /// Time spent on local compilation in milliseconds.
    pub local_build_ms: u64,
    /// Time spent on rsync upload in milliseconds.
    pub rsync_up_ms: u64,
    /// Time spent on remote compilation in milliseconds.
    pub compilation_ms: u64,
    /// Time spent on rsync download in milliseconds.
    pub rsync_down_ms: u64,
    /// Total time for the entire verification in milliseconds.
    pub total_ms: u64,
    /// Error message if verification failed.
    pub error: Option<String>,
    /// The test marker ID that was embedded in the binary.
    pub test_marker: String,
    /// The canary verdict token (bd-784xt): `reproduced` (byte-equivalent),
    /// `toolchain_drift` (bytes differ but the worker is healthy — advisory PASS),
    /// `miscompile` (same-toolchain byte mismatch — FAIL), or `missing_marker`
    /// (the build is corrupt / not ours — FAIL). [`Self::success`] is true for the
    /// first two. See [`crate::binary_hash::CanaryVerdict`].
    pub verdict: String,
}

/// Configuration for a remote compilation test.
#[derive(Debug, Clone)]
pub struct RemoteCompilationTest {
    /// Worker to test compilation on.
    pub worker: WorkerConfig,
    /// Path to the test project (must be a Rust project with src/main.rs or src/lib.rs).
    pub test_project: PathBuf,
    /// Timeout for the entire test operation.
    pub timeout: Duration,
    /// SSH options for connections.
    pub ssh_options: SshOptions,
    /// Whether to use release mode for builds.
    pub release_mode: bool,
    /// Binary name to verify (defaults to project directory name).
    pub binary_name: Option<String>,
    /// Remote base directory for builds.
    pub remote_base: String,
    /// Unique suffix appended to the remote project directory for this test run.
    pub remote_path_suffix: String,
}

/// Resolve the `cargo` executable for the LOCAL reference build.
///
/// The daemon runs with a minimal, systemd-style `PATH` (e.g.
/// `/usr/local/bin:/usr/bin:...`) that does NOT include `~/.cargo/bin`, so a bare
/// `Command::new("cargo")` fails with ENOENT and silently wedges the self-test
/// canary. Resolve robustly: honor an explicit `CARGO` override, then the rustup
/// default at `$HOME/.cargo/bin/cargo`, and only fall back to a bare `cargo`
/// (PATH lookup) when neither is present.
fn resolve_cargo_binary() -> std::ffi::OsString {
    resolve_cargo_binary_from(std::env::var_os("CARGO"), std::env::var_os("HOME"))
}

/// Pure core of [`resolve_cargo_binary`]: pick the cargo executable from an
/// explicit `CARGO` override and a `HOME` directory. Split out so the resolution
/// order is unit-testable without mutating process-global env vars.
fn resolve_cargo_binary_from(
    cargo_override: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> std::ffi::OsString {
    if let Some(explicit) = cargo_override
        && !explicit.is_empty()
    {
        return explicit;
    }
    if let Some(home) = home {
        let candidate = PathBuf::from(home).join(".cargo").join("bin").join("cargo");
        if candidate.is_file() {
            return candidate.into_os_string();
        }
    }
    std::ffi::OsString::from("cargo")
}

/// Read the Cargo package name from `<project>/Cargo.toml` (the `[package] name`
/// field). Cargo names the built binary after the package (not the directory),
/// so the verification hash step must resolve the artifact by package name.
/// Returns `None` if the manifest is absent/unparseable or has no package name.
fn cargo_package_name(project: &Path) -> Option<String> {
    let manifest = std::fs::read_to_string(project.join("Cargo.toml")).ok()?;
    let table = toml::from_str::<toml::Table>(&manifest).ok()?;
    table
        .get("package")
        .and_then(toml::Value::as_table)
        .and_then(|pkg| pkg.get("name"))
        .and_then(toml::Value::as_str)
        .map(ToString::to_string)
}

fn use_mock_transport(worker: &WorkerConfig) -> bool {
    mock::is_mock_enabled() || mock::is_mock_worker(worker)
}

fn sanitize_remote_path_component(component: &str, fallback: &str) -> String {
    let sanitized = component
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
                ch
            } else {
                '-'
            }
        })
        .collect::<String>();
    let trimmed = sanitized.trim_matches('-');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_remote_path_suffix(suffix: &str) -> String {
    sanitize_remote_path_component(suffix, "run")
}

fn join_remote_path(base: &str, child: &str) -> String {
    let base = base.trim_end_matches('/');
    if base.is_empty() {
        format!("/{child}")
    } else {
        format!("{base}/{child}")
    }
}

/// Cancellation of a self-test must stop both cargo and rsync's SSH child.
/// Drain pipes before reaping the group leader, retaining its PID ownership
/// even if it exits while a descendant still holds an output pipe open.
async fn self_test_command_output(command: &mut Command) -> std::io::Result<Output> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut process = OwnedProcessGroup::spawn(command)?;
    let stdout = process.child.stdout.take();
    let stderr = process.child.stderr.take();
    let read_stdout = async {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = stdout {
            pipe.read_to_end(&mut bytes).await?;
        }
        Ok::<_, std::io::Error>(bytes)
    };
    let read_stderr = async {
        let mut bytes = Vec::new();
        if let Some(mut pipe) = stderr {
            pipe.read_to_end(&mut bytes).await?;
        }
        Ok::<_, std::io::Error>(bytes)
    };
    let (stdout, stderr) = tokio::try_join!(read_stdout, read_stderr)?;
    let status = process.wait().await?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

impl Default for RemoteCompilationTest {
    fn default() -> Self {
        Self {
            worker: WorkerConfig::default(),
            test_project: PathBuf::new(),
            timeout: Duration::from_secs(300),
            ssh_options: SshOptions::default(),
            release_mode: true,
            binary_name: None,
            remote_base: "/tmp/rch_self_test".to_string(),
            remote_path_suffix: format!("run-{}", Uuid::new_v4()),
        }
    }
}

impl RemoteCompilationTest {
    /// Create a new remote compilation test.
    pub fn new(worker: WorkerConfig, test_project: PathBuf) -> Self {
        Self {
            worker,
            test_project,
            ..Default::default()
        }
    }

    /// Set the timeout for the test.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Set SSH options.
    pub fn with_ssh_options(mut self, options: SshOptions) -> Self {
        self.ssh_options = options;
        self
    }

    /// Set release mode (default: true).
    pub fn with_release_mode(mut self, release: bool) -> Self {
        self.release_mode = release;
        self
    }

    /// Set the binary name to verify.
    pub fn with_binary_name(mut self, name: impl Into<String>) -> Self {
        self.binary_name = Some(name.into());
        self
    }

    /// Set the remote project path suffix.
    pub fn with_remote_path_suffix(mut self, suffix: impl AsRef<str>) -> Self {
        self.remote_path_suffix = sanitize_remote_path_suffix(suffix.as_ref());
        self
    }

    /// Run the remote compilation verification test.
    ///
    /// This performs the full pipeline:
    /// 1. Apply test change to make binary unique
    /// 2. Build locally for reference hash
    /// 3. rsync source to worker
    /// 4. Build on worker
    /// 5. rsync artifacts back
    /// 6. Compare hashes
    pub async fn run(&self) -> Result<VerificationResult> {
        let start = Instant::now();

        info!(
            "Starting remote compilation verification for {:?} on worker {}",
            self.test_project, self.worker.id
        );

        // 1. Apply test change to make binary unique
        let change = TestCodeChange::for_main_rs(&self.test_project)
            .or_else(|_| TestCodeChange::for_lib_rs(&self.test_project))
            .context("Failed to create test change - no src/main.rs or src/lib.rs found")?;
        let _guard = TestChangeGuard::new(change.clone())?;
        let test_marker = change.change_id.clone();

        info!("Applied test marker: {}", test_marker);

        // 2. Build locally first
        info!("Building locally for reference hash");
        let local_build_start = Instant::now();
        self.build_local().await.context("Local build failed")?;
        let local_build_ms = local_build_start.elapsed().as_millis() as u64;
        info!("Local build complete in {}ms", local_build_ms);

        let local_binary_path = self.local_binary_path();
        let local_hash = compute_binary_hash(&local_binary_path)
            .with_context(|| format!("Failed to hash local binary: {:?}", local_binary_path))?;
        info!("Local hash: {}", &local_hash.code_hash[..16]);

        // 3. rsync up to worker
        info!("Syncing source to worker {}", self.worker.id);
        let rsync_up_start = Instant::now();
        self.rsync_to_worker()
            .await
            .context("rsync to worker failed")?;
        let rsync_up_ms = rsync_up_start.elapsed().as_millis() as u64;
        info!("rsync upload complete in {}ms", rsync_up_ms);

        // 4. Build on worker
        info!("Building on remote worker");
        let compile_start = Instant::now();
        self.build_remote().await.context("Remote build failed")?;
        let compilation_ms = compile_start.elapsed().as_millis() as u64;
        info!("Remote build complete in {}ms", compilation_ms);

        // 5. rsync back
        info!("Syncing artifacts from worker");
        let rsync_down_start = Instant::now();
        self.rsync_from_worker()
            .await
            .context("rsync from worker failed")?;
        let rsync_down_ms = rsync_down_start.elapsed().as_millis() as u64;
        info!("rsync download complete in {}ms", rsync_down_ms);

        // 6. Compute remote binary hash
        let remote_binary_path = self.remote_binary_path();
        let remote_hash = compute_binary_hash(&remote_binary_path)
            .with_context(|| format!("Failed to hash remote binary: {:?}", remote_binary_path))?;
        info!("Remote hash: {}", &remote_hash.code_hash[..16]);

        // 7. Classify the canary verdict (bd-784xt). Byte-for-byte identity to the
        // orchestrator's reference build is ADVISORY: a healthy worker whose rustc
        // nightly differs legitimately produces different codegen, so a strict
        // equality check false-failed healthy workers on a heterogeneous fleet.
        // The injected marker proves the binary is the build we asked for (catches
        // corruption / a stale artifact); a byte mismatch on a *confirmed-
        // identical* toolchain is a genuine miscompile. Toolchain parity is not
        // probed in this path, so a mismatch with the marker present resolves to
        // advisory drift (PASS) rather than a false failure.
        let verdict = classify_returned_canary(
            &remote_binary_path,
            &test_marker,
            &local_hash,
            &remote_hash,
            None,
        )?;
        let success = verdict.passed();
        let total_ms = start.elapsed().as_millis() as u64;

        let local_short = &local_hash.code_hash[..local_hash.code_hash.len().min(16)];
        let remote_short = &remote_hash.code_hash[..remote_hash.code_hash.len().min(16)];
        let error = if success {
            if verdict.is_advisory() {
                info!(
                    "Verification PASSED (advisory {}): worker healthy; codegen differs from the \
                     orchestrator toolchain (local={local_short} remote={remote_short})",
                    verdict.reason_code().unwrap_or("RCH-I018"),
                );
            } else {
                info!("Verification PASSED: remote build reproduced the reference binary");
            }
            None
        } else {
            let code = verdict.reason_code().unwrap_or("RCH-E203");
            let msg = if verdict == CanaryVerdict::MissingMarker {
                format!(
                    "[{code}] canary missing test marker '{test_marker}' — remote build is corrupt or not ours"
                )
            } else {
                format!(
                    "[{code}] canary {} — local={local_short} remote={remote_short}",
                    verdict.as_str(),
                )
            };
            warn!("Verification FAILED: {}", msg);
            Some(msg)
        };

        Ok(VerificationResult {
            success,
            local_hash,
            remote_hash,
            local_build_ms,
            rsync_up_ms,
            compilation_ms,
            rsync_down_ms,
            total_ms,
            error,
            test_marker,
            verdict: verdict.as_str().to_string(),
        })
    }

    /// Get the path to the local binary after build.
    fn local_binary_path(&self) -> PathBuf {
        let binary_name = self.get_binary_name();
        let profile = if self.release_mode {
            "release"
        } else {
            "debug"
        };
        self.test_project
            .join("target")
            .join(profile)
            .join(binary_name)
    }

    /// Get the path where remote binary will be stored locally after retrieval.
    fn remote_binary_path(&self) -> PathBuf {
        let binary_name = self.get_binary_name();
        let profile = if self.release_mode {
            "release"
        } else {
            "debug"
        };
        self.test_project
            .join("target")
            .join(format!("{}_remote", profile))
            .join(binary_name)
    }

    /// Get the binary name to verify.
    ///
    /// Prefers an explicit override, then the actual Cargo package name from the
    /// project's `Cargo.toml` (cargo names the binary after the PACKAGE, with `-`
    /// normalized to `_`), and only falls back to the directory name. The
    /// directory-name heuristic is wrong whenever the dir and package names
    /// differ — e.g. the self-test fixture lives in a `project/` dir but its
    /// package is `rch_self_test`, so the produced binary is `rch_self_test`, not
    /// `project`; reading Cargo.toml makes the hash step find the real artifact.
    fn get_binary_name(&self) -> String {
        if let Some(name) = self.binary_name.clone() {
            return name;
        }
        // An empty project path is not a real project root: `cargo_package_name`
        // would join "Cargo.toml" against an empty path and read `<cwd>/Cargo.toml`,
        // misattributing the binary to whatever package the process happens to run
        // in. Only consult the manifest for a real path; otherwise fall through to
        // the file-name / "unknown" fallback.
        if !self.test_project.as_os_str().is_empty()
            && let Some(pkg) = cargo_package_name(&self.test_project)
        {
            return pkg.replace('-', "_");
        }
        self.test_project
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .replace('-', "_")
    }

    /// Get the remote project path on the worker.
    fn remote_project_path(&self) -> String {
        let project_name = self
            .test_project
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| sanitize_remote_path_component(n, "self_test"))
            .unwrap_or_else(|| "self_test".to_string());
        let remote_path_suffix = sanitize_remote_path_suffix(&self.remote_path_suffix);
        let project_dir = format!("{project_name}-{remote_path_suffix}");
        join_remote_path(&self.remote_base, &project_dir)
    }

    /// Get the remote artifact source for rsync retrieval.
    fn remote_artifact_source(&self, profile: &str, flavor: RsyncFlavor) -> String {
        let remote_path = self.remote_project_path();
        let remote_target = format!("{}/target/{profile}/", remote_path.trim_end_matches('/'));
        format!(
            "{}@{}:{}",
            self.worker.user,
            self.worker.host,
            flavor.remote_path_arg(&remote_target)
        )
    }

    /// Build the isolated remote CARGO_HOME shell *expression* for a single
    /// build attempt. The temp base is resolved on the worker at execution time
    /// (see [`remote_cargo_home_base_prelude`]), honoring `$TMPDIR` / `/data/tmp`
    /// rather than hardcoding `/tmp`, so large caches stay off a tmpfs `/tmp`.
    /// The returned string references the prelude's shell variable and must be
    /// used in a `$VAR`-expanding (double-quoted) context.
    fn remote_cargo_home_path(&self, session_id: &str) -> String {
        let worker_id = sanitize_remote_path_component(self.worker.id.as_str(), "worker");
        let session_id = sanitize_remote_path_component(session_id, "session");
        remote_cargo_home_expr(&format!("{worker_id}-{session_id}"))
    }

    fn rsync_ssh_command(&self, can_disable_background: bool) -> String {
        // Self-tests own these short-lived transfers. User SSH settings must
        // not multiply attempts, borrow another master, or fork a persistent
        // connection that outlives administrative disablement.
        let mut command = format!(
            "ssh {} -o StrictHostKeyChecking=accept-new -o BatchMode=yes \
             -o ConnectionAttempts=1 -o ConnectTimeout={} \
             -o ControlMaster=no -o ControlPersist=no -o ControlPath=none",
            crate::ssh_utils::identity_shell_args(&self.worker.identity_file),
            self.ssh_options.connect_timeout.as_secs().max(1),
        );
        if can_disable_background {
            command.push_str(" -o ForkAfterAuthentication=no");
        }
        command
    }

    async fn rsync_output(&self, command: &mut Command) -> Result<Output> {
        // The local capability probe and transfer share one deadline. Older
        // clients cannot fork through this unsupported configuration setting;
        // newer clients must override it before loading the user's config.
        tokio::time::timeout(self.timeout, async {
            let can_disable_background = crate::ssh::ssh_can_disable_background(
                Path::new("ssh"),
                self.ssh_options.connect_timeout.min(self.timeout),
            )
            .await?;
            command
                .arg("-e")
                .arg(self.rsync_ssh_command(can_disable_background));
            self_test_command_output(command).await.map_err(Into::into)
        })
        .await
        .context("Self-test rsync timed out during SSH capability detection or transfer")?
    }

    /// Build the project locally.
    async fn build_local(&self) -> Result<()> {
        let mut cmd = Command::new(resolve_cargo_binary());
        cmd.arg("build");

        if self.release_mode {
            cmd.arg("--release");
        }

        cmd.current_dir(&self.test_project)
            .env("CARGO_INCREMENTAL", "0") // Disable incremental for reproducibility
            // Pin the output to the test project's own `target/` so the produced
            // binary lands exactly where `local_binary_path()` reads it. The
            // daemon inherits a process-wide `CARGO_TARGET_DIR` (it redirects its
            // OWN builds to a shared cache); left unoverridden it sends the canary
            // binary there instead, and the subsequent local-hash step fails.
            .env("CARGO_TARGET_DIR", self.test_project.join("target"))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        debug!(
            "Running local build: cargo build {}",
            if self.release_mode { "--release" } else { "" }
        );

        let output = self_test_command_output(&mut cmd)
            .await
            .context("Failed to execute cargo build")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("Local build failed: {}", stderr);
        }

        Ok(())
    }

    /// Sync source files to the worker via rsync.
    async fn rsync_to_worker(&self) -> Result<()> {
        let remote_path = self.remote_project_path();
        let escaped_remote_path = escape(Cow::from(&remote_path));

        if use_mock_transport(&self.worker) {
            let mut client = MockSshClient::new(self.worker.clone(), MockConfig::from_env());
            client.connect().await?;
            let mkdir_cmd = format!("mkdir -p -- {}", escaped_remote_path);
            let mkdir_result = client.execute(&mkdir_cmd).await?;
            client.disconnect().await?;

            if !mkdir_result.success() {
                bail!("Failed to create remote directory: {}", mkdir_result.stderr);
            }

            let rsync = MockRsync::new(MockRsyncConfig::from_env());
            let destination = format!(
                "{}@{}:{}",
                self.worker.user,
                self.worker.host,
                RsyncFlavor::Unknown.remote_path_arg(&remote_path)
            );
            rsync
                .sync_to_remote(&self.test_project.display().to_string(), &destination, &[])
                .await?;
            return Ok(());
        }

        // First ensure remote directory exists
        let mut client = SshClient::new(self.worker.clone(), self.ssh_options.clone());
        client.connect().await?;
        let mkdir_cmd = format!("mkdir -p -- {}", escaped_remote_path);
        // Always disconnect, even on error/timeout — see the build path below: a
        // dropped RemoteChild is not reaped while the ControlMaster is alive, so
        // `?` before disconnect() would leak the remote process.
        let mkdir_result = client.execute(&mkdir_cmd).await;
        if let Err(e) = client.disconnect().await {
            warn!(
                "Failed to disconnect from {} after remote mkdir: {}",
                self.worker.id, e
            );
        }
        let mkdir_result = mkdir_result?;

        if !mkdir_result.success() {
            bail!("Failed to create remote directory: {}", mkdir_result.stderr);
        }

        let resolved = resolve_rsync_cached(None)?;
        let destination = format!(
            "{}@{}:{}",
            self.worker.user,
            self.worker.host,
            resolved.flavor.remote_path_arg(&remote_path)
        );

        let mut cmd = Command::new(&resolved.path);
        configure_rsync_remote_args(cmd.as_std_mut());
        cmd.arg("-az")
            .arg("--rsync-path")
            .arg(
                resolved
                    .flavor
                    .remote_path_command("rsync".to_owned(), &remote_path),
            )
            .arg("--no-owner")
            .arg("--no-group")
            .arg("--delete")
            .arg("--exclude")
            .arg("target/")
            .arg("--exclude")
            .arg(".git/")
            .arg(format!("{}/", self.test_project.display()))
            .arg(&destination)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        debug!(
            "Running rsync to worker: {:?}",
            cmd.as_std().get_args().collect::<Vec<_>>()
        );

        let output = self
            .rsync_output(&mut cmd)
            .await
            .context("Failed to execute rsync")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("rsync to worker failed: {}", stderr);
        }

        Ok(())
    }

    /// The shell command that builds the project on the worker, with a cargo
    /// home of its own to prevent cache lock contention.
    ///
    /// That cargo home is a new entry in the worker's temp base. Ordinary
    /// builds only need their durable cache inside the base to be writable, so
    /// a base that belongs to another user suits them but not this command. It
    /// then uses the remote project directory, which must be writable anyway
    /// for the target directory. The choice belongs here and not in the shared
    /// prelude: ordinary builds and GC locate the durable cache through that.
    fn remote_build_command(&self, session_id: &str) -> String {
        let remote_path = self.remote_project_path();
        let escaped_remote_path = escape(Cow::from(&remote_path));

        // `cargo_home` is a shell *expression* (`${RCH_CH_BASE}/rch-cargo-home-…`)
        // resolved on the worker by the prelude below — double-quote it (not
        // shell-escape) so `$RCH_CH_BASE` expands; its suffix is charset-safe.
        let cargo_home = self.remote_cargo_home_path(session_id);
        let quoted_cargo_home = format!("\"{cargo_home}\"");
        let cargo_target_dir = format!("{}/target", remote_path);
        let escaped_cargo_target_dir = escape(Cow::from(&cargo_target_dir));
        let cargo_home_base_prelude = remote_cargo_home_base_prelude();

        let cargo_args = if self.release_mode {
            "cargo build --release"
        } else {
            "cargo build"
        };
        // Preserve the cargo status after removing the isolated cache.
        format!(
            "{cargo_home_base_prelude}; [ -w \"${{{base}}}\" ] && [ -x \"${{{base}}}\" ] || {base}={}; mkdir -p -- {} {} && cd {} && CARGO_HOME={} CARGO_TARGET_DIR={} CARGO_INCREMENTAL=0 {}; status=$?; rm -rf -- {}; exit $status",
            escaped_remote_path,
            quoted_cargo_home,
            escaped_cargo_target_dir,
            escaped_remote_path,
            quoted_cargo_home,
            escaped_cargo_target_dir,
            cargo_args,
            quoted_cargo_home,
            base = RCH_CARGO_HOME_BASE_VAR
        )
    }

    /// Build the project on the remote worker.
    async fn build_remote(&self) -> Result<()> {
        let build_cmd = self.remote_build_command(&Uuid::new_v4().simple().to_string());

        debug!(
            "Running remote build with isolated cargo cache: {}",
            build_cmd
        );

        if use_mock_transport(&self.worker) {
            let mut client = MockSshClient::new(self.worker.clone(), MockConfig::from_env());
            client.connect().await?;
            let result = client.execute(&build_cmd).await?;
            client.disconnect().await?;

            if !result.success() {
                bail!(
                    "Remote build failed (exit {}): {}",
                    result.exit_code,
                    result.stderr
                );
            }

            return Ok(());
        }

        let mut client = SshClient::new(self.worker.clone(), self.ssh_options.clone());
        client.connect().await?;
        // Capture the result and ALWAYS disconnect, even on error/timeout. On an
        // execute() timeout the inner RemoteChild is dropped, but dropping it does
        // NOT kill the remote process while the SSH ControlMaster is alive — only
        // closing the session (disconnect) reaps it. Propagating `?` straight from
        // execute() would skip disconnect() and leak a timed-out `cargo build`
        // that keeps burning worker CPU and holding cache/target locks until sshd
        // reaps it. The disconnect error is best-effort and must not mask the
        // primary build error.
        let result = client.execute(&build_cmd).await;
        if let Err(e) = client.disconnect().await {
            warn!(
                "Failed to disconnect from {} after remote build: {}",
                self.worker.id, e
            );
        }
        let result = result?;

        if !result.success() {
            bail!(
                "Remote build failed (exit {}): {}",
                result.exit_code,
                result.stderr
            );
        }

        Ok(())
    }

    /// Sync build artifacts from the worker via rsync.
    async fn rsync_from_worker(&self) -> Result<()> {
        let profile = if self.release_mode {
            "release"
        } else {
            "debug"
        };

        // Create local destination directory for remote artifacts
        let local_dest = self
            .test_project
            .join("target")
            .join(format!("{}_remote", profile));
        std::fs::create_dir_all(&local_dest)
            .with_context(|| format!("Failed to create directory: {:?}", local_dest))?;

        if use_mock_transport(&self.worker) {
            let rsync = MockRsync::new(MockRsyncConfig::from_env());
            let remote_target = self.remote_artifact_source(profile, RsyncFlavor::Unknown);
            rsync
                .retrieve_artifacts(&remote_target, &local_dest.display().to_string(), &[])
                .await?;
            return Ok(());
        }

        let resolved = resolve_rsync_cached(None)?;
        let remote_target = self.remote_artifact_source(profile, resolved.flavor);
        let raw_target = format!(
            "{}/target/{profile}/",
            self.remote_project_path().trim_end_matches('/')
        );

        let mut cmd = Command::new(&resolved.path);
        configure_rsync_remote_args(cmd.as_std_mut());
        cmd.arg("-az")
            .arg("--rsync-path")
            .arg(
                resolved
                    .flavor
                    .remote_path_command("rsync".to_owned(), &raw_target),
            )
            .arg("--no-owner")
            .arg("--no-group")
            .arg(&remote_target)
            .arg(format!("{}/", local_dest.display()))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        debug!(
            "Running rsync from worker: {:?}",
            cmd.as_std().get_args().collect::<Vec<_>>()
        );

        let output = self
            .rsync_output(&mut cmd)
            .await
            .context("Failed to retrieve artifacts")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("rsync from worker failed: {}", stderr);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::{
        MockConfig, MockRsyncConfig, clear_global_invocations, clear_mock_overrides,
        global_rsync_invocations_snapshot, global_ssh_invocations_snapshot, is_mock_enabled,
        set_mock_enabled_override, set_mock_rsync_config_override, set_mock_ssh_config_override,
    };
    use crate::test_guard;
    use crate::testing::{TestLogger, TestPhase};
    use crate::types::WorkerId;

    #[tokio::test]
    async fn offline_worker_self_test_owned_command_preserves_output_and_status() {
        let mut command = Command::new("sh");
        command.args([
            "-c",
            "printf 'build output'; printf 'build diagnostic' >&2; exit 7",
        ]);
        let output = self_test_command_output(&mut command).await.unwrap();
        assert_eq!(output.status.code(), Some(7));
        assert_eq!(output.stdout, b"build output");
        assert_eq!(output.stderr, b"build diagnostic");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn offline_worker_self_test_cancellation_stops_owned_descendants() {
        for leader_exits in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let root = directory.path().to_path_buf();
            let task = tokio::spawn(async move {
                let mut command = Command::new("sh");
                command
                    .args([
                        "-c",
                        r#"printf '%s\n' "$$" > "$1/parent"
sleep 30 &
printf '%s\n' "$!" > "$1/child"
if [ "$2" = exit ]; then exit 0; fi
wait
"#,
                        "rch-self-test-child-tree",
                    ])
                    .arg(root)
                    .arg(if leader_exits { "exit" } else { "wait" });
                self_test_command_output(&mut command).await
            });
            let (parent, child) = tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let pid = |name| {
                        std::fs::read_to_string(directory.path().join(name))
                            .ok()?
                            .trim()
                            .parse::<u32>()
                            .ok()
                    };
                    if let (Some(parent), Some(child)) = (pid("parent"), pid("child")) {
                        break (parent, child);
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("the fixture must start both real processes");
            assert!(!task.is_finished(), "the descendant still holds its pipes");
            task.abort();
            assert!(task.await.unwrap_err().is_cancelled());
            tokio::time::timeout(Duration::from_secs(3), async {
                loop {
                    let parent_reaped =
                        !Path::new(&format!("/proc/{parent}")).try_exists().unwrap();
                    let child_terminated =
                        match std::fs::read_to_string(format!("/proc/{child}/stat")) {
                            Ok(stat) => matches!(
                                stat.rsplit_once(") ")
                                    .and_then(|(_, fields)| fields.chars().next()),
                                Some('Z' | 'X')
                            ),
                            Err(error) => error.kind() == std::io::ErrorKind::NotFound,
                        };
                    if parent_reaped && child_terminated {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("cancellation must reap the owned leader and stop its SSH-like descendant");
        }
    }

    #[tokio::test]
    async fn offline_worker_self_test_ssh_policy_overrides_user_reconnect_settings() {
        let directory = tempfile::tempdir().unwrap();
        let ssh_config = directory.path().join("ssh-config");
        let can_disable_background = crate::ssh::ssh_can_disable_background(
            std::path::Path::new("ssh"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        std::fs::write(
            &ssh_config,
            format!(
                "Host *\n ControlMaster auto\n ControlPersist 600\n\
                 ControlPath /tmp/rch-self-test-inherited\n ConnectionAttempts 9\n ConnectTimeout 120\n{}",
                if can_disable_background { " ForkAfterAuthentication yes\n" } else { "" },
            ),
        )
        .unwrap();
        let mut test = RemoteCompilationTest::default();
        test.ssh_options.connect_timeout = Duration::from_secs(7);
        test.worker.host = "fixture.invalid".into();
        test.worker.user = "builder".into();
        test.worker.tags = vec![crate::types::os_tag("windows")];
        test.worker.identity_file = directory
            .path()
            .join("key with spaces")
            .display()
            .to_string();

        let mut rsync_shell = Command::new("sh");
        rsync_shell
            .arg("-c")
            .arg(format!(
                "{} -G -F \"$1\" fixture.invalid",
                test.rsync_ssh_command(can_disable_background)
            ))
            .arg("rch-self-test-ssh-config")
            .arg(&ssh_config);
        let windows_argv = crate::ssh::system_ssh_argv(
            &test.worker,
            &crate::ssh::RemoteShellCommand {
                command: "sh -s".into(),
                stdin_script: None,
            },
            Duration::ZERO,
            can_disable_background,
        );
        let mut windows_shell = Command::new(&windows_argv[0]);
        windows_shell
            .args(["-G", "-F"])
            .arg(&ssh_config)
            .args(&windows_argv[1..]);
        for (mut command, expected_timeout) in [(rsync_shell, 7), (windows_shell, 8)] {
            // OpenSSH -G resolves real precedence without connecting anywhere.
            let output = self_test_command_output(&mut command).await.unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            let resolved = String::from_utf8(output.stdout).unwrap();
            for expected in [
                "controlmaster false".to_string(),
                "controlpersist no".to_string(),
                "connectionattempts 1".to_string(),
                format!("connecttimeout {expected_timeout}"),
            ] {
                assert!(resolved.lines().any(|line| line == expected), "{resolved}");
            }
            assert!(!resolved.contains("controlpath /tmp/rch-self-test-inherited"));
            if can_disable_background {
                assert!(
                    resolved
                        .lines()
                        .any(|line| line == "forkafterauthentication no")
                );
            }
        }
    }

    #[test]
    fn self_test_rsync_foreground_option_is_capability_gated() {
        let test = RemoteCompilationTest::default();
        let old_client = test.rsync_ssh_command(false);
        let new_client = test.rsync_ssh_command(true);
        assert!(!old_client.contains("ForkAfterAuthentication"));
        assert!(new_client.ends_with(" -o ForkAfterAuthentication=no"));
        for command in [old_client, new_client] {
            for option in [
                "ConnectionAttempts=1",
                "ControlMaster=no",
                "ControlPersist=no",
                "ControlPath=none",
            ] {
                assert!(command.contains(option), "{command}");
            }
        }
    }

    #[test]
    fn returned_canary_requires_readable_nonempty_marker_and_preserves_drift_policy() {
        use std::io::Write;

        // Marker/classifier integration only, not compiled-worker proof.
        let retained = tempfile::tempdir().unwrap().keep();
        let present = retained.join("marker-present.bin");
        let absent = retained.join("marker-absent.bin");
        let missing = retained.join("never-created.bin");
        let directory = retained.join("not-a-binary");
        let marker = "rch-returned-canary-test-marker";
        let present_bytes = format!("prefix\0{marker}\0suffix").into_bytes();
        let absent_bytes = b"prefix\0different-marker\0suffix";
        std::fs::File::create_new(&present)
            .unwrap()
            .write_all(&present_bytes)
            .unwrap();
        std::fs::File::create_new(&absent)
            .unwrap()
            .write_all(absent_bytes)
            .unwrap();
        std::fs::create_dir(&directory).unwrap();

        let local = BinaryHashResult {
            full_hash: "supplied-local-full-hash".to_owned(),
            code_hash: "supplied-local-code-hash".to_owned(),
            text_section_size: 100,
            is_debug: false,
        };
        for drift in [false, true] {
            let mut remote = local.clone();
            if drift {
                remote.full_hash = "supplied-remote-full-hash".to_owned();
                remote.code_hash = "supplied-remote-code-hash".to_owned();
            }
            let verdict =
                classify_returned_canary(&present, marker, &local, &remote, None).unwrap();
            assert_eq!(
                verdict,
                if drift {
                    CanaryVerdict::ToolchainDrift
                } else {
                    CanaryVerdict::Reproduced
                }
            );
            assert!(verdict.passed());
            assert_eq!(verdict.is_advisory(), drift);

            let verdict = classify_returned_canary(&absent, marker, &local, &remote, None).unwrap();
            assert_eq!(verdict, CanaryVerdict::MissingMarker);
            assert!(!verdict.passed());

            for artifact in [&missing, &directory] {
                let error =
                    classify_returned_canary(artifact, marker, &local, &remote, None).unwrap_err();
                assert!(format!("{error:#}").contains("Failed to verify returned canary identity"));
                assert!(format!("{error:#}").contains("Failed to read binary"));
                let cause = error
                    .chain()
                    .find_map(|cause| cause.downcast_ref::<std::io::Error>())
                    .expect("the real artifact read error must remain in the chain");
                if artifact == &missing {
                    assert_eq!(cause.kind(), std::io::ErrorKind::NotFound);
                }
            }
            let error = classify_returned_canary(&present, "", &local, &remote, None).unwrap_err();
            assert!(error.to_string().contains("empty identity marker"));
        }
        assert_eq!(std::fs::read(&present).unwrap(), present_bytes);
        assert_eq!(std::fs::read(&absent).unwrap(), absent_bytes);
        assert!(!missing.exists());
        assert!(directory.is_dir());
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(retained).unwrap().count(), 3);
    }

    #[test]
    fn resolve_cargo_binary_prefers_override_then_rustup_then_path() {
        use std::ffi::OsString;

        // An explicit CARGO override always wins.
        assert_eq!(
            resolve_cargo_binary_from(Some(OsString::from("/opt/cargo")), None),
            OsString::from("/opt/cargo")
        );

        // An empty override is ignored (falls through to HOME / PATH).
        assert_eq!(
            resolve_cargo_binary_from(Some(OsString::new()), None),
            OsString::from("cargo")
        );

        // With no override and no rustup cargo present under HOME, fall back to a
        // bare `cargo` (PATH lookup).
        let empty_home = tempfile::tempdir().unwrap();
        assert_eq!(
            resolve_cargo_binary_from(None, Some(empty_home.path().as_os_str().to_os_string())),
            OsString::from("cargo")
        );

        // When `$HOME/.cargo/bin/cargo` exists (the rustup default the daemon's
        // minimal PATH omits), resolve to it absolutely.
        let home = tempfile::tempdir().unwrap();
        let cargo_bin = home.path().join(".cargo").join("bin");
        std::fs::create_dir_all(&cargo_bin).unwrap();
        let cargo_path = cargo_bin.join("cargo");
        std::fs::write(&cargo_path, b"#!/bin/sh\n").unwrap();
        assert_eq!(
            resolve_cargo_binary_from(None, Some(home.path().as_os_str().to_os_string())),
            cargo_path.into_os_string()
        );
    }

    #[test]
    fn cargo_package_name_reads_package_not_directory() {
        // The self-test fixture's real shape: a `project/` dir whose package is
        // `rch_self_test` — cargo names the binary after the package, so reading
        // the directory name (`project`) would look for a non-existent artifact.
        let dir = tempfile::tempdir().unwrap();
        let proj = dir.path().join("project");
        std::fs::create_dir_all(&proj).unwrap();
        std::fs::write(
            proj.join("Cargo.toml"),
            "[package]\nname = \"rch_self_test\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[dependencies]\n",
        )
        .unwrap();
        assert_eq!(cargo_package_name(&proj).as_deref(), Some("rch_self_test"));

        // No manifest -> None (caller falls back to the directory name).
        let empty = dir.path().join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert_eq!(cargo_package_name(&empty), None);
    }

    fn init_test_logging() {
        let _ = tracing_subscriber::fmt()
            .with_test_writer()
            .with_max_level(tracing::Level::DEBUG)
            .try_init();
    }

    // ========================
    // VerificationResult tests
    // ========================

    #[test]
    fn verification_result_serializes_roundtrip() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("verification_result_serializes_roundtrip");

        let result = VerificationResult {
            success: true,
            local_hash: BinaryHashResult {
                full_hash: "abc123".to_string(),
                code_hash: "def456".to_string(),
                text_section_size: 12345,
                is_debug: false,
            },
            remote_hash: BinaryHashResult {
                full_hash: "abc123".to_string(),
                code_hash: "def456".to_string(),
                text_section_size: 12345,
                is_debug: false,
            },
            local_build_ms: 1200,
            rsync_up_ms: 100,
            compilation_ms: 5000,
            rsync_down_ms: 200,
            total_ms: 5300,
            error: None,
            test_marker: "RCH_TEST_12345".to_string(),
            verdict: "reproduced".to_string(),
        };

        logger.log(TestPhase::Execute, "Serializing VerificationResult to JSON");
        let json = serde_json::to_string(&result).unwrap();
        logger.log_with_data(
            TestPhase::Execute,
            "Serialized result",
            serde_json::json!({ "json_len": json.len() }),
        );

        let restored: VerificationResult = serde_json::from_str(&json).unwrap();

        logger.log(TestPhase::Verify, "Checking restored fields");
        assert!(restored.success);
        assert_eq!(restored.rsync_up_ms, 100);
        assert_eq!(restored.compilation_ms, 5000);
        assert_eq!(restored.test_marker, "RCH_TEST_12345");

        logger.pass();
    }

    #[test]
    fn verification_result_with_error() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("verification_result_with_error");

        let result = VerificationResult {
            success: false,
            local_hash: BinaryHashResult {
                full_hash: "abc".to_string(),
                code_hash: "local_hash".to_string(),
                text_section_size: 1000,
                is_debug: false,
            },
            remote_hash: BinaryHashResult {
                full_hash: "xyz".to_string(),
                code_hash: "remote_hash".to_string(),
                text_section_size: 1000,
                is_debug: false,
            },
            local_build_ms: 900,
            rsync_up_ms: 50,
            compilation_ms: 3000,
            rsync_down_ms: 50,
            total_ms: 3100,
            error: Some("Binary hash mismatch".to_string()),
            test_marker: "RCH_TEST_99999".to_string(),
            verdict: "reproduced".to_string(),
        };

        logger.log(TestPhase::Verify, "Checking failed verification result");
        assert!(!result.success);
        assert!(result.error.is_some());
        assert_eq!(result.error.as_ref().unwrap(), "Binary hash mismatch");

        logger.log_with_data(
            TestPhase::Verify,
            "Error captured correctly",
            serde_json::json!({ "error": result.error }),
        );
        logger.pass();
    }

    #[test]
    fn verification_result_serializes_with_all_fields() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("verification_result_serializes_with_all_fields");

        let result = VerificationResult {
            success: false,
            local_hash: BinaryHashResult {
                full_hash: "full_local".to_string(),
                code_hash: "code_local".to_string(),
                text_section_size: 5000,
                is_debug: true,
            },
            remote_hash: BinaryHashResult {
                full_hash: "full_remote".to_string(),
                code_hash: "code_remote".to_string(),
                text_section_size: 5001,
                is_debug: true,
            },
            local_build_ms: 2500,
            rsync_up_ms: 300,
            compilation_ms: 15000,
            rsync_down_ms: 400,
            total_ms: 18200,
            error: Some("Size mismatch: 5000 vs 5001".to_string()),
            test_marker: "RCH_FULL_TEST".to_string(),
            verdict: "reproduced".to_string(),
        };

        logger.log(TestPhase::Execute, "Serializing result with all fields");
        let json = serde_json::to_string_pretty(&result).unwrap();

        // Verify all fields are present in serialization
        assert!(json.contains("\"success\": false"));
        assert!(json.contains("\"local_build_ms\": 2500"));
        assert!(json.contains("\"rsync_up_ms\": 300"));
        assert!(json.contains("\"compilation_ms\": 15000"));
        assert!(json.contains("\"rsync_down_ms\": 400"));
        assert!(json.contains("\"total_ms\": 18200"));
        assert!(json.contains("RCH_FULL_TEST"));
        assert!(json.contains("Size mismatch"));

        logger.log_with_data(
            TestPhase::Verify,
            "All fields serialized",
            serde_json::json!({ "fields_checked": 8 }),
        );
        logger.pass();
    }

    // ========================
    // RemoteCompilationTest tests
    // ========================

    #[test]
    fn remote_compilation_test_default_values() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("remote_compilation_test_default_values");

        let test = RemoteCompilationTest::default();

        logger.log(TestPhase::Verify, "Checking default values");
        assert_eq!(test.timeout, Duration::from_secs(300));
        assert!(test.release_mode);
        assert!(test.binary_name.is_none());
        assert_eq!(test.remote_base, "/tmp/rch_self_test");
        assert!(test.remote_path_suffix.starts_with("run-"));

        logger.log_with_data(
            TestPhase::Verify,
            "Default values correct",
            serde_json::json!({
                "timeout_secs": 300,
                "release_mode": true,
                "remote_base": "/tmp/rch_self_test",
                "remote_path_suffix": &test.remote_path_suffix
            }),
        );
        logger.pass();
    }

    #[test]
    fn remote_compilation_test_builder_pattern() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("remote_compilation_test_builder_pattern");

        let worker = WorkerConfig {
            id: WorkerId::new("test-worker"),
            host: "worker.example.com".to_string(),
            user: "builder".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 4,
            ..Default::default()
        };

        logger.log(TestPhase::Execute, "Building test with custom options");
        let test = RemoteCompilationTest::new(worker.clone(), PathBuf::from("/tmp/project"))
            .with_timeout(Duration::from_secs(120))
            .with_release_mode(false)
            .with_binary_name("my_binary");

        logger.log(TestPhase::Verify, "Checking builder-set values");
        assert_eq!(test.timeout, Duration::from_secs(120));
        assert!(!test.release_mode);
        assert_eq!(test.binary_name, Some("my_binary".to_string()));
        assert_eq!(test.worker.id.as_str(), "test-worker");

        logger.pass();
    }

    #[test]
    fn remote_compilation_test_with_ssh_options() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("remote_compilation_test_with_ssh_options");

        let worker = WorkerConfig {
            id: WorkerId::new("w1"),
            host: "host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 1,
            ..Default::default()
        };

        let ssh_opts = SshOptions {
            connect_timeout: Duration::from_secs(30),
            command_timeout: Duration::from_secs(600),
            ..Default::default()
        };

        logger.log(TestPhase::Execute, "Creating test with custom SSH options");
        let test = RemoteCompilationTest::new(worker, PathBuf::from("/tmp/project"))
            .with_ssh_options(ssh_opts);

        logger.log(TestPhase::Verify, "Checking SSH options");
        assert_eq!(test.ssh_options.connect_timeout, Duration::from_secs(30));
        assert_eq!(test.ssh_options.command_timeout, Duration::from_secs(600));

        logger.pass();
    }

    #[test]
    fn remote_compilation_test_binary_path_release() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("remote_compilation_test_binary_path_release");

        let worker = WorkerConfig {
            id: WorkerId::new("w1"),
            host: "host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 1,
            ..Default::default()
        };

        let test = RemoteCompilationTest::new(worker, PathBuf::from("/home/user/my-project"))
            .with_release_mode(true)
            .with_binary_name("my_binary");

        let local_path = test.local_binary_path();
        let remote_path = test.remote_binary_path();

        logger.log_with_data(
            TestPhase::Execute,
            "Computed binary paths",
            serde_json::json!({
                "local": local_path.to_string_lossy(),
                "remote": remote_path.to_string_lossy()
            }),
        );

        assert!(
            local_path
                .to_string_lossy()
                .contains("target/release/my_binary")
        );
        assert!(
            remote_path
                .to_string_lossy()
                .contains("target/release_remote/my_binary")
        );

        logger.pass();
    }

    #[test]
    fn remote_compilation_test_binary_path_debug() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("remote_compilation_test_binary_path_debug");

        let worker = WorkerConfig {
            id: WorkerId::new("w1"),
            host: "host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 1,
            ..Default::default()
        };

        let test = RemoteCompilationTest::new(worker, PathBuf::from("/home/user/my-project"))
            .with_release_mode(false)
            .with_binary_name("my_binary");

        let local_path = test.local_binary_path();
        let remote_path = test.remote_binary_path();

        logger.log_with_data(
            TestPhase::Execute,
            "Computed debug binary paths",
            serde_json::json!({
                "local": local_path.to_string_lossy(),
                "remote": remote_path.to_string_lossy()
            }),
        );

        assert!(
            local_path
                .to_string_lossy()
                .contains("target/debug/my_binary")
        );
        assert!(
            remote_path
                .to_string_lossy()
                .contains("target/debug_remote/my_binary")
        );

        logger.pass();
    }

    #[test]
    fn remote_compilation_test_infers_binary_name() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("remote_compilation_test_infers_binary_name");

        let worker = WorkerConfig {
            id: WorkerId::new("w1"),
            host: "host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 1,
            ..Default::default()
        };

        // Test with hyphenated project name (should convert to underscore)
        let test = RemoteCompilationTest::new(worker, PathBuf::from("/home/user/my-cool-project"));

        let binary_name = test.get_binary_name();
        logger.log_with_data(
            TestPhase::Execute,
            "Inferred binary name",
            serde_json::json!({ "binary_name": &binary_name }),
        );

        assert_eq!(binary_name, "my_cool_project");

        logger.pass();
    }

    #[test]
    fn remote_compilation_test_infers_binary_name_edge_cases() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("remote_compilation_test_infers_binary_name_edge_cases");

        let worker = WorkerConfig {
            id: WorkerId::new("w1"),
            host: "host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 1,
            ..Default::default()
        };

        // Test with multiple hyphens
        let test1 =
            RemoteCompilationTest::new(worker.clone(), PathBuf::from("/a/b/my-very-cool-project"));
        assert_eq!(test1.get_binary_name(), "my_very_cool_project");

        // Test with underscores (should remain unchanged)
        let test2 =
            RemoteCompilationTest::new(worker.clone(), PathBuf::from("/a/b/my_project_name"));
        assert_eq!(test2.get_binary_name(), "my_project_name");

        // Test with mixed
        let test3 = RemoteCompilationTest::new(worker.clone(), PathBuf::from("/a/b/my-project_v2"));
        assert_eq!(test3.get_binary_name(), "my_project_v2");

        // Test with explicit binary name (should override)
        let test4 = RemoteCompilationTest::new(worker.clone(), PathBuf::from("/a/b/my-project"))
            .with_binary_name("custom");
        assert_eq!(test4.get_binary_name(), "custom");

        logger.log_with_data(
            TestPhase::Verify,
            "All edge cases handled",
            serde_json::json!({ "cases_tested": 4 }),
        );
        logger.pass();
    }

    #[test]
    fn remote_compilation_test_remote_project_path() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("remote_compilation_test_remote_project_path");

        let worker = WorkerConfig {
            id: WorkerId::new("w1"),
            host: "host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 1,
            ..Default::default()
        };

        let test = RemoteCompilationTest::new(worker, PathBuf::from("/home/user/test-project"));

        let remote_path = test.remote_project_path();
        logger.log_with_data(
            TestPhase::Execute,
            "Computed remote path",
            serde_json::json!({ "remote_path": &remote_path }),
        );

        assert!(
            remote_path.starts_with("/tmp/rch_self_test/test-project-run-"),
            "remote path should include a unique run suffix: {remote_path}"
        );

        logger.pass();
    }

    #[test]
    fn remote_compilation_test_custom_remote_path_suffix() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("remote_compilation_test_custom_remote_path_suffix");

        let worker = WorkerConfig {
            id: WorkerId::new("w1"),
            host: "host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 1,
            ..Default::default()
        };

        let test = RemoteCompilationTest::new(worker, PathBuf::from("/home/user/test-project"))
            .with_remote_path_suffix("run/42 attempt 1");

        let remote_path = test.remote_project_path();
        logger.log_with_data(
            TestPhase::Execute,
            "Computed remote path with custom suffix",
            serde_json::json!({ "remote_path": &remote_path }),
        );

        assert_eq!(
            remote_path,
            "/tmp/rch_self_test/test-project-run-42-attempt-1"
        );

        logger.pass();
    }

    #[test]
    fn remote_compilation_test_remote_path_sanitizes_public_suffix_field() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test(
            "remote_compilation_test_remote_path_sanitizes_public_suffix_field",
        );

        let worker = WorkerConfig {
            id: WorkerId::new("w1"),
            host: "host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 1,
            ..Default::default()
        };

        let mut test = RemoteCompilationTest::new(worker, PathBuf::from("/home/user/test-project"));
        test.remote_path_suffix = "../unsafe path".to_string();

        let remote_path = test.remote_project_path();
        logger.log_with_data(
            TestPhase::Execute,
            "Computed remote path with directly-mutated suffix",
            serde_json::json!({ "remote_path": &remote_path }),
        );

        assert_eq!(
            remote_path,
            "/tmp/rch_self_test/test-project-..-unsafe-path"
        );

        logger.pass();
    }

    #[test]
    fn remote_compilation_test_instances_do_not_share_remote_paths() {
        let _guard = test_guard!();
        let logger =
            TestLogger::for_test("remote_compilation_test_instances_do_not_share_remote_paths");

        let worker = WorkerConfig {
            id: WorkerId::new("w1"),
            host: "host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 1,
            ..Default::default()
        };

        let first = RemoteCompilationTest::new(worker.clone(), PathBuf::from("/home/user/project"));
        let second = RemoteCompilationTest::new(worker, PathBuf::from("/home/user/project"));

        let first_path = first.remote_project_path();
        let second_path = second.remote_project_path();
        logger.log_with_data(
            TestPhase::Verify,
            "Computed independent remote paths",
            serde_json::json!({
                "first_path": &first_path,
                "second_path": &second_path
            }),
        );

        assert_ne!(first_path, second_path);

        logger.pass();
    }

    #[test]
    fn remote_compilation_test_with_custom_remote_base() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("remote_compilation_test_with_custom_remote_base");

        let worker = WorkerConfig {
            id: WorkerId::new("w1"),
            host: "host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 1,
            ..Default::default()
        };

        let mut test = RemoteCompilationTest::new(worker, PathBuf::from("/home/user/project"))
            .with_remote_path_suffix("custom-suffix");
        test.remote_base = "/custom/build/dir/".to_string();

        let remote_path = test.remote_project_path();
        logger.log_with_data(
            TestPhase::Execute,
            "Computed remote path with custom base",
            serde_json::json!({
                "remote_base": "/custom/build/dir/",
                "remote_path": &remote_path
            }),
        );

        assert_eq!(remote_path, "/custom/build/dir/project-custom-suffix");

        logger.pass();
    }

    #[test]
    fn remote_compilation_test_artifact_source_uses_rsync_argument_mode() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("remote_compilation_test_artifact_source_argument_mode");

        let worker = WorkerConfig {
            id: WorkerId::new("w1"),
            host: "host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 1,
            ..Default::default()
        };

        let mut test = RemoteCompilationTest::new(worker, PathBuf::from("/home/user/project"))
            .with_remote_path_suffix("run-1");
        for base in ["/tmp/plain", "/tmp/p q", "/tmp/x:y"] {
            test.remote_base = base.to_string();
            let target = format!("{base}/project-run-1/target/release/");
            assert_eq!(
                test.remote_artifact_source("release", RsyncFlavor::Unknown),
                format!("user@host:{target}")
            );
            let legacy = RsyncFlavor::OpenRsync { protocol: Some(29) };
            let expected = if base == "/tmp/plain" {
                target
            } else {
                format!("'{target}'")
            };
            assert_eq!(
                test.remote_artifact_source("release", legacy),
                format!("user@host:{expected}")
            );
        }

        logger.pass();
    }

    #[test]
    fn remote_compilation_test_cargo_home_sanitizes_worker_id() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("remote_compilation_test_cargo_home_sanitizes_worker_id");

        let worker = WorkerConfig {
            id: WorkerId::new("worker/one with spaces"),
            host: "host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 1,
            ..Default::default()
        };

        let test = RemoteCompilationTest::new(worker, PathBuf::from("/home/user/project"));
        let cargo_home = test.remote_cargo_home_path("run/7 with spaces");
        logger.log_with_data(
            TestPhase::Verify,
            "Computed sanitized cargo home",
            serde_json::json!({ "cargo_home": &cargo_home }),
        );

        // The worker_id/session_id are still sanitized into the basename, but the
        // base is now a worker-resolved shell variable (honoring $TMPDIR /
        // /data/tmp) instead of a hardcoded /tmp.
        assert_eq!(
            cargo_home,
            "${RCH_CH_BASE}/rch-cargo-home-worker-one-with-spaces-run-7-with-spaces"
        );

        logger.pass();
    }

    /// The prelude must never bake in `/tmp`: it resolves the staging base on the
    /// worker from `$TMPDIR` → `/data/tmp` → `/tmp` at execution time. rchd runs
    /// under systemd without PAM's `/etc/environment`, so this explicit resolution
    /// (not a client-baked path) is what keeps caches off a tmpfs `/tmp`.
    #[test]
    fn cargo_home_base_prelude_does_not_hardcode_tmp() {
        let prelude = remote_cargo_home_base_prelude();
        // Sets the documented variable, references $TMPDIR and /data/tmp.
        assert!(prelude.contains(RCH_CARGO_HOME_BASE_VAR), "{prelude}");
        assert!(
            prelude.contains("$TMPDIR") || prelude.contains("${TMPDIR"),
            "{prelude}"
        );
        assert!(prelude.contains("/data/tmp"), "{prelude}");
        // The guards must inspect the shell variable's value, not the literal
        // string "RCH_CH_BASE"; otherwise the prelude falls through to /tmp.
        assert!(prelude.contains("[ -n \"${RCH_CH_BASE}\" ]"), "{prelude}");
        assert!(prelude.contains("[ -d \"${RCH_CH_BASE}\" ]"), "{prelude}");
        assert!(!prelude.contains("[ -n \"RCH_CH_BASE\" ]"), "{prelude}");
        assert!(!prelude.contains("[ -d \"RCH_CH_BASE\" ]"), "{prelude}");
        // /tmp only as the last-resort fallback, never as the leading base.
        assert!(
            !prelude.contains("/tmp/rch"),
            "must not bake a /tmp path: {prelude}"
        );
    }

    /// End-to-end behavioral check of the prelude's resolution order, executed
    /// under POSIX `sh` so a regression in the snippet is actually caught.
    #[cfg(unix)]
    #[test]
    fn cargo_home_base_prelude_resolves_tmpdir_first_then_data_tmp() {
        use std::process::Command;
        use tempfile::tempdir;

        let prelude = remote_cargo_home_base_prelude();
        let var = RCH_CARGO_HOME_BASE_VAR;
        // Run the prelude then echo the resolved base, under controlled $TMPDIR.
        let run = |tmpdir_env: Option<&str>| -> String {
            let mut cmd = Command::new("sh");
            cmd.arg("-c")
                .arg(format!("{prelude}; printf '%s' \"${var}\""));
            cmd.env_remove("TMPDIR");
            if let Some(v) = tmpdir_env {
                cmd.env("TMPDIR", v);
            }
            let out = cmd.output().expect("run prelude under sh");
            String::from_utf8_lossy(&out.stdout).into_owned()
        };

        // $TMPDIR set to a real dir wins.
        let dir = tempdir().expect("tempdir");
        let real = dir.path().to_str().unwrap();
        assert_eq!(run(Some(real)), real, "a real $TMPDIR must be honored");

        // $TMPDIR unset → /data/tmp if it exists, else /tmp. Either is acceptable
        // and proves we never depend on $TMPDIR being present (the systemd case).
        let resolved = run(None);
        assert!(
            resolved == "/data/tmp" || resolved == "/tmp",
            "unset $TMPDIR must fall back to /data/tmp or /tmp, got {resolved:?}"
        );

        // A bogus $TMPDIR (not a directory) must be rejected in favor of the
        // existing fallback, never used blindly.
        let bogus = run(Some("/nonexistent-rch-tmpdir-xyz"));
        assert!(
            bogus == "/data/tmp" || bogus == "/tmp",
            "a non-directory $TMPDIR must be rejected, got {bogus:?}"
        );

        // The worker's capability report finds the same base without a shell.
        for tmpdir in [
            None,
            Some(""),
            Some(real),
            Some("/nonexistent-rch-tmpdir-xyz"),
        ] {
            assert_eq!(
                crate::cargo_home_base(tmpdir.map(std::ffi::OsStr::new)),
                PathBuf::from(run(tmpdir)),
                "{tmpdir:?}"
            );
        }
    }

    /// Issue #182: a worker whose temp base belongs to another user runs
    /// ordinary builds, so the self-test build must work there too.
    #[cfg(unix)]
    #[test]
    fn self_test_build_works_where_the_temp_base_is_not_writable() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;

        let temp = tempfile::tempdir().expect("tempdir");
        // A stand-in for cargo: it prints its cargo home and fails with 7.
        let cargo =
            r#"cargo() { [ -w "$CARGO_HOME" ] || return 9; printf %s "$CARGO_HOME"; return 7; }"#;
        let mut test = RemoteCompilationTest::new(
            WorkerConfig {
                id: WorkerId::new("worker"),
                ..Default::default()
            },
            PathBuf::from("/home/user/project"),
        );
        test.remote_base = temp.path().join("remote").to_str().unwrap().to_string();
        let project = PathBuf::from(test.remote_project_path());

        for (name, mode) in [("own", 0o755), ("foreign", 0o555)] {
            let base = temp.path().join(name);
            fs::create_dir(&base).expect("create base");
            fs::set_permissions(&base, fs::Permissions::from_mode(mode)).expect("set mode");
            // Root may write anywhere, so for root the base is never foreign.
            let writable = fs::create_dir(base.join("probe")).is_ok();
            assert!(writable || mode == 0o555, "{name}");
            let output = Command::new("sh")
                .arg("-c")
                .arg(format!("{cargo}; {}", test.remote_build_command(name)))
                .env("TMPDIR", &base)
                .output()
                .expect("run the build command");
            assert_eq!(output.status.code(), Some(7), "{name}: {output:?}");
            let cargo_home = PathBuf::from(String::from_utf8(output.stdout).unwrap());
            let parent = if writable { &base } else { &project };
            assert_eq!(
                cargo_home,
                parent.join(format!("rch-cargo-home-worker-{name}"))
            );
            assert!(!cargo_home.exists(), "{name}: the cargo home is removed");
        }
    }

    #[test]
    fn verification_result_timing_fields() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("verification_result_timing_fields");

        let result = VerificationResult {
            success: true,
            local_hash: BinaryHashResult {
                full_hash: "a".to_string(),
                code_hash: "b".to_string(),
                text_section_size: 100,
                is_debug: false,
            },
            remote_hash: BinaryHashResult {
                full_hash: "a".to_string(),
                code_hash: "b".to_string(),
                text_section_size: 100,
                is_debug: false,
            },
            local_build_ms: 1200,
            rsync_up_ms: 150,
            compilation_ms: 8000,
            rsync_down_ms: 200,
            total_ms: 8500,
            error: None,
            test_marker: "RCH_TEST_1".to_string(),
            verdict: "reproduced".to_string(),
        };

        // Verify timing breakdown makes sense
        let sum = result.rsync_up_ms + result.compilation_ms + result.rsync_down_ms;
        logger.log_with_data(
            TestPhase::Verify,
            "Checking timing consistency",
            serde_json::json!({
                "sum_of_phases": sum,
                "total_reported": result.total_ms
            }),
        );

        // Total should be >= sum (may include overhead)
        assert!(result.total_ms >= sum - 100); // Allow some timing variance

        logger.pass();
    }

    // ========================
    // use_mock_transport tests
    // ========================

    #[test]
    fn use_mock_transport_with_mock_host() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("use_mock_transport_with_mock_host");

        let worker = WorkerConfig {
            id: WorkerId::new("mock-worker"),
            host: "mock://localhost".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id".to_string(),
            total_slots: 4,
            ..Default::default()
        };

        logger.log(TestPhase::Execute, "Testing mock:// host detection");
        assert!(use_mock_transport(&worker));

        logger.pass();
    }

    /// Test use_mock_transport with real host and mock disabled.
    /// Uses global mock state - run with `cargo test -- --test-threads=1`.
    #[test]
    #[ignore = "uses global mock state; run with --test-threads=1"]
    fn use_mock_transport_with_real_host() {
        let logger = TestLogger::for_test("use_mock_transport_with_real_host");

        // Ensure mock mode is disabled
        set_mock_enabled_override(Some(false));

        let worker = WorkerConfig {
            id: WorkerId::new("real-worker"),
            host: "192.168.1.100".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id".to_string(),
            total_slots: 4,
            ..Default::default()
        };

        logger.log(TestPhase::Execute, "Testing real host (mock disabled)");
        assert!(!use_mock_transport(&worker));

        clear_mock_overrides();
        logger.pass();
    }

    /// Test use_mock_transport with real host but global mock override.
    /// Uses global mock state - run with `cargo test -- --test-threads=1`.
    #[test]
    #[ignore = "uses global mock state; run with --test-threads=1"]
    fn use_mock_transport_with_global_override() {
        let logger = TestLogger::for_test("use_mock_transport_with_global_override");

        // Enable mock mode globally
        set_mock_enabled_override(Some(true));

        let worker = WorkerConfig {
            id: WorkerId::new("real-worker"),
            host: "192.168.1.100".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id".to_string(),
            total_slots: 4,
            ..Default::default()
        };

        logger.log(
            TestPhase::Execute,
            "Testing real host with global mock override",
        );
        assert!(use_mock_transport(&worker));

        clear_mock_overrides();
        logger.pass();
    }

    // ========================
    // Async transport tests (using mock)
    // These tests use global mock state and must be run with --test-threads=1
    // ========================

    /// Test rsync_to_worker with mock transport succeeds.
    #[tokio::test]
    #[ignore = "uses global mock state; run with --test-threads=1"]
    async fn rsync_to_worker_mock_success() {
        init_test_logging();
        let logger = TestLogger::for_test("rsync_to_worker_mock_success");

        // Enable mock mode
        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(MockConfig::success()));
        set_mock_rsync_config_override(Some(MockRsyncConfig::success()));
        clear_global_invocations();

        let worker = WorkerConfig {
            id: WorkerId::new("mock-worker"),
            host: "mock://localhost".to_string(),
            user: "testuser".to_string(),
            identity_file: "~/.ssh/mock_key".to_string(),
            total_slots: 4,
            ..Default::default()
        };

        // Create a temporary directory for testing
        let temp_dir = tempfile::tempdir().unwrap();
        let test_project = temp_dir.path().to_path_buf();

        let test = RemoteCompilationTest::new(worker, test_project);

        logger.log(
            TestPhase::Execute,
            "Calling rsync_to_worker with mock transport",
        );
        let result = test.rsync_to_worker().await;

        logger.log_with_data(
            TestPhase::Verify,
            "Checking rsync result",
            serde_json::json!({ "success": result.is_ok() }),
        );

        assert!(result.is_ok());

        // Verify invocations were recorded
        let ssh_invocations = global_ssh_invocations_snapshot();
        let rsync_invocations = global_rsync_invocations_snapshot();

        logger.log_with_data(
            TestPhase::Verify,
            "Mock invocations recorded",
            serde_json::json!({
                "ssh_calls": ssh_invocations.len(),
                "rsync_calls": rsync_invocations.len()
            }),
        );

        // Should have SSH calls (connect, mkdir, disconnect) and rsync call
        assert!(!ssh_invocations.is_empty());
        assert!(!rsync_invocations.is_empty());

        clear_mock_overrides();
        logger.pass();
    }

    /// Test rsync_to_worker fails when SSH connection fails.
    #[tokio::test]
    #[ignore = "uses global mock state; run with --test-threads=1"]
    async fn rsync_to_worker_mock_ssh_failure() {
        init_test_logging();
        let logger = TestLogger::for_test("rsync_to_worker_mock_ssh_failure");

        // Enable mock mode with SSH connection failure
        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(MockConfig::connection_failure()));
        clear_global_invocations();

        let worker = WorkerConfig {
            id: WorkerId::new("mock-worker"),
            host: "mock://localhost".to_string(),
            user: "testuser".to_string(),
            identity_file: "~/.ssh/mock_key".to_string(),
            total_slots: 4,
            ..Default::default()
        };

        let temp_dir = tempfile::tempdir().unwrap();
        let test_project = temp_dir.path().to_path_buf();

        let test = RemoteCompilationTest::new(worker, test_project);

        logger.log(
            TestPhase::Execute,
            "Calling rsync_to_worker with failing SSH",
        );
        let result = test.rsync_to_worker().await;

        logger.log_with_data(
            TestPhase::Verify,
            "Checking failure result",
            serde_json::json!({
                "is_err": result.is_err(),
                "error": result.as_ref().err().map(|e| e.to_string())
            }),
        );

        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("Connection failed") || err_msg.contains("failed"));

        clear_mock_overrides();
        logger.pass();
    }

    /// Test build_remote with mock transport succeeds.
    #[tokio::test]
    #[ignore = "uses global mock state; run with --test-threads=1"]
    async fn build_remote_mock_success() {
        init_test_logging();
        let logger = TestLogger::for_test("build_remote_mock_success");

        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(MockConfig::success()));
        clear_global_invocations();

        let worker = WorkerConfig {
            id: WorkerId::new("mock-worker"),
            host: "mock://localhost".to_string(),
            user: "testuser".to_string(),
            identity_file: "~/.ssh/mock_key".to_string(),
            total_slots: 4,
            ..Default::default()
        };

        let temp_dir = tempfile::tempdir().unwrap();
        let test_project = temp_dir.path().to_path_buf();

        let test = RemoteCompilationTest::new(worker, test_project);

        logger.log(
            TestPhase::Execute,
            "Calling build_remote with mock transport",
        );
        let result = test.build_remote().await;

        logger.log_with_data(
            TestPhase::Verify,
            "Checking build result",
            serde_json::json!({ "success": result.is_ok() }),
        );

        assert!(result.is_ok());

        // Verify SSH execution happened
        let ssh_invocations = global_ssh_invocations_snapshot();
        assert!(ssh_invocations.iter().any(|inv| {
            inv.command
                .as_ref()
                .is_some_and(|c| c.contains("cargo build"))
        }));

        clear_mock_overrides();
        logger.pass();
    }

    /// Test build_remote fails when remote command fails.
    #[tokio::test]
    #[ignore = "uses global mock state; run with --test-threads=1"]
    async fn build_remote_mock_command_failure() {
        init_test_logging();
        let logger = TestLogger::for_test("build_remote_mock_command_failure");

        // Configure mock to fail command execution
        set_mock_enabled_override(Some(true));
        set_mock_ssh_config_override(Some(MockConfig::command_failure(1, "compilation error")));
        clear_global_invocations();

        let worker = WorkerConfig {
            id: WorkerId::new("mock-worker"),
            host: "mock://localhost".to_string(),
            user: "testuser".to_string(),
            identity_file: "~/.ssh/mock_key".to_string(),
            total_slots: 4,
            ..Default::default()
        };

        let temp_dir = tempfile::tempdir().unwrap();
        let test_project = temp_dir.path().to_path_buf();

        let test = RemoteCompilationTest::new(worker, test_project);

        logger.log(
            TestPhase::Execute,
            "Calling build_remote with failing command",
        );
        let result = test.build_remote().await;

        logger.log_with_data(
            TestPhase::Verify,
            "Checking failure",
            serde_json::json!({
                "is_err": result.is_err(),
                "error": result.as_ref().err().map(|e| e.to_string())
            }),
        );

        // Note: command_failure sets fail_execute=true, which returns Err
        assert!(result.is_err());

        clear_mock_overrides();
        logger.pass();
    }

    /// Test rsync_from_worker with mock transport succeeds.
    #[tokio::test]
    #[ignore = "uses global mock state; run with --test-threads=1"]
    async fn rsync_from_worker_mock_success() {
        init_test_logging();
        let logger = TestLogger::for_test("rsync_from_worker_mock_success");

        set_mock_enabled_override(Some(true));
        set_mock_rsync_config_override(Some(MockRsyncConfig::success()));
        clear_global_invocations();

        let worker = WorkerConfig {
            id: WorkerId::new("mock-worker"),
            host: "mock://localhost".to_string(),
            user: "testuser".to_string(),
            identity_file: "~/.ssh/mock_key".to_string(),
            total_slots: 4,
            ..Default::default()
        };

        let temp_dir = tempfile::tempdir().unwrap();
        let test_project = temp_dir.path().to_path_buf();

        let test = RemoteCompilationTest::new(worker, test_project);

        logger.log(
            TestPhase::Execute,
            "Calling rsync_from_worker with mock transport",
        );
        let result = test.rsync_from_worker().await;

        logger.log_with_data(
            TestPhase::Verify,
            "Checking rsync result",
            serde_json::json!({ "success": result.is_ok() }),
        );

        assert!(result.is_ok());

        // Verify artifact retrieval was called
        let rsync_invocations = global_rsync_invocations_snapshot();
        assert!(!rsync_invocations.is_empty());

        clear_mock_overrides();
        logger.pass();
    }

    /// Test rsync_from_worker fails when artifact retrieval fails.
    #[tokio::test]
    #[ignore = "uses global mock state; run with --test-threads=1"]
    async fn rsync_from_worker_mock_artifact_failure() {
        init_test_logging();
        let logger = TestLogger::for_test("rsync_from_worker_mock_artifact_failure");

        set_mock_enabled_override(Some(true));
        set_mock_rsync_config_override(Some(MockRsyncConfig::artifact_failure()));
        clear_global_invocations();

        let worker = WorkerConfig {
            id: WorkerId::new("mock-worker"),
            host: "mock://localhost".to_string(),
            user: "testuser".to_string(),
            identity_file: "~/.ssh/mock_key".to_string(),
            total_slots: 4,
            ..Default::default()
        };

        let temp_dir = tempfile::tempdir().unwrap();
        let test_project = temp_dir.path().to_path_buf();

        let test = RemoteCompilationTest::new(worker, test_project);

        logger.log(
            TestPhase::Execute,
            "Calling rsync_from_worker with failing artifacts",
        );
        let result = test.rsync_from_worker().await;

        logger.log_with_data(
            TestPhase::Verify,
            "Checking failure",
            serde_json::json!({
                "is_err": result.is_err(),
                "error": result.as_ref().err().map(|e| e.to_string())
            }),
        );

        assert!(result.is_err());

        clear_mock_overrides();
        logger.pass();
    }

    // ========================
    // Edge case tests
    // ========================

    #[test]
    fn remote_compilation_test_empty_project_path() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("remote_compilation_test_empty_project_path");

        let worker = WorkerConfig {
            id: WorkerId::new("w1"),
            host: "host".to_string(),
            user: "user".to_string(),
            identity_file: "~/.ssh/id_rsa".to_string(),
            total_slots: 1,
            ..Default::default()
        };

        // Empty path should still work (uses "unknown" as fallback)
        let test = RemoteCompilationTest::new(worker, PathBuf::new());

        let binary_name = test.get_binary_name();
        logger.log_with_data(
            TestPhase::Execute,
            "Binary name for empty path",
            serde_json::json!({ "binary_name": &binary_name }),
        );

        // Should fall back to "unknown"
        assert_eq!(binary_name, "unknown");

        logger.pass();
    }

    #[test]
    fn verification_result_zero_timings() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("verification_result_zero_timings");

        let result = VerificationResult {
            success: true,
            local_hash: BinaryHashResult {
                full_hash: "h".to_string(),
                code_hash: "c".to_string(),
                text_section_size: 0,
                is_debug: false,
            },
            remote_hash: BinaryHashResult {
                full_hash: "h".to_string(),
                code_hash: "c".to_string(),
                text_section_size: 0,
                is_debug: false,
            },
            local_build_ms: 0,
            rsync_up_ms: 0,
            compilation_ms: 0,
            rsync_down_ms: 0,
            total_ms: 0,
            error: None,
            test_marker: "ZERO".to_string(),
            verdict: "reproduced".to_string(),
        };

        logger.log(TestPhase::Execute, "Serializing zero-timing result");
        let json = serde_json::to_string(&result).unwrap();
        let restored: VerificationResult = serde_json::from_str(&json).unwrap();

        assert_eq!(restored.local_build_ms, 0);
        assert_eq!(restored.total_ms, 0);
        assert!(restored.success);

        logger.pass();
    }

    #[test]
    fn verification_result_max_timings() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("verification_result_max_timings");

        let result = VerificationResult {
            success: true,
            local_hash: BinaryHashResult {
                full_hash: "h".to_string(),
                code_hash: "c".to_string(),
                text_section_size: u64::MAX,
                is_debug: false,
            },
            remote_hash: BinaryHashResult {
                full_hash: "h".to_string(),
                code_hash: "c".to_string(),
                text_section_size: u64::MAX,
                is_debug: false,
            },
            local_build_ms: u64::MAX,
            rsync_up_ms: u64::MAX,
            compilation_ms: u64::MAX,
            rsync_down_ms: u64::MAX,
            total_ms: u64::MAX,
            error: None,
            test_marker: "MAX".to_string(),
            verdict: "reproduced".to_string(),
        };

        logger.log(TestPhase::Execute, "Serializing max-timing result");
        let json = serde_json::to_string(&result).unwrap();
        let restored: VerificationResult = serde_json::from_str(&json).unwrap();

        assert_eq!(restored.total_ms, u64::MAX);
        assert!(restored.success);

        logger.pass();
    }

    #[test]
    fn is_mock_enabled_respects_overrides() {
        let _guard = test_guard!();
        let logger = TestLogger::for_test("is_mock_enabled_respects_overrides");

        // Start with clean state
        clear_mock_overrides();

        // Without override, depends on env (we'll set it false)
        set_mock_enabled_override(Some(false));
        assert!(!is_mock_enabled());

        // With override true
        set_mock_enabled_override(Some(true));
        assert!(is_mock_enabled());

        // Clear and test again
        clear_mock_overrides();
        set_mock_enabled_override(Some(false));
        assert!(!is_mock_enabled());

        clear_mock_overrides();
        logger.pass();
    }
}
