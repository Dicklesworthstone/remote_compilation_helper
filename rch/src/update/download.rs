//! Download release artifacts with verification.

use super::types::{
    ReleaseAsset, UpdateCheck, UpdateError, current_release_archive_extension,
    current_release_targets, current_target,
};
use super::verify::{verify_checksum, verify_checksum_and_signature};
use crate::ui::OutputContext;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

mod transport;

/// Progress callback for download updates.
#[allow(dead_code)]
pub type DownloadProgress = Box<dyn Fn(u64, u64) + Send>;

/// Result of a successful download.
#[allow(dead_code)]
pub struct DownloadedRelease {
    pub archive_path: PathBuf,
    pub checksum_verified: bool,
    pub signature_verified: Option<bool>,
    pub version: String,
    _download_dir: UpdateDownloadDir,
}

struct UpdateDownloadDir {
    path: PathBuf,
}

impl UpdateDownloadDir {
    fn new() -> Self {
        Self {
            path: std::env::temp_dir().join(format!("rch-update-{}", uuid::Uuid::new_v4())),
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for UpdateDownloadDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// A pinned Minisign signature can authenticate an update without cosign.
fn should_enforce_signature(has_bundle: bool, skip_verify: bool, cosign_available: bool) -> bool {
    has_bundle && !skip_verify && cosign_available
}

/// Resolve one release before preview or confirmation. These are advertised
/// files only. Installation still requires verification of downloaded bytes.
pub(super) struct SelectedRelease<'a> {
    version: String,
    pub(super) archive: &'a ReleaseAsset,
    pub(super) checksum: Option<&'a ReleaseAsset>,
    minisign: Option<&'a ReleaseAsset>,
    sigstore: Option<&'a ReleaseAsset>,
    cosign_available: bool,
    pub(super) skip_verify: bool,
}

pub(super) fn select_release(
    update: &UpdateCheck,
    skip_verify: bool,
) -> Result<SelectedRelease<'_>, UpdateError> {
    let version = update.latest_version.to_string();
    let archive = find_archive_asset(&update.assets, &version)?;
    let checksum = find_checksum_asset(&update.assets, archive);
    if !skip_verify && checksum.is_none() {
        return Err(UpdateError::ChecksumMissing {
            asset: archive.name.clone(),
        });
    }
    let companion = |suffix: &str| {
        let name = format!("{}{}", archive.name, suffix);
        update.assets.iter().find(|asset| asset.name == name)
    };
    let minisign = companion(".minisig");
    let sigstore = companion(".sigstore.json");
    let cosign_available = sigstore.is_some() && which::which("cosign").is_ok();
    if !skip_verify && minisign.is_none() && !cosign_available {
        return Err(UpdateError::SignatureVerificationFailed(format!(
            "{} needs a pinned-key .minisig or a Sigstore bundle with cosign installed",
            archive.name
        )));
    }
    Ok(SelectedRelease {
        version,
        archive,
        checksum,
        minisign,
        sigstore,
        cosign_available,
        skip_verify,
    })
}

pub(super) async fn download_release(
    ctx: &OutputContext,
    selected: SelectedRelease<'_>,
) -> Result<DownloadedRelease, UpdateError> {
    let archive_asset = selected.archive;
    let skip_verify = selected.skip_verify;
    if !ctx.is_json() {
        println!(
            "Downloading {} ({} bytes)...",
            archive_asset.name, archive_asset.size
        );
    }

    // Download to a per-update temp directory. The install lock is acquired
    // later, so a shared path lets concurrent `rch update` invocations corrupt
    // each other's archive, checksum, or signature files before verification.
    let temp_dir = UpdateDownloadDir::new();
    tokio::fs::create_dir(temp_dir.path())
        .await
        .map_err(|e| UpdateError::DownloadFailed(format!("Failed to create temp dir: {}", e)))?;

    let archive_path = asset_temp_path(temp_dir.path(), &archive_asset.name)?;

    // Download with retries. GitHub release-asset downloads are served via a
    // CDN that intermittently returns 5xx (esp. 504 Gateway Timeout) and 429
    // under load; a short retry-with-backoff rides those out instead of forcing
    // a manual install.
    download_with_retry(
        &archive_asset.browser_download_url,
        &archive_path,
        &archive_asset.name,
        archive_asset.size,
        MAX_DOWNLOAD_ATTEMPTS,
    )
    .await?;

    // Verify checksum if available
    let (checksum_verified, signature_verified) = if let Some(checksum_asset) = selected.checksum {
        if !ctx.is_json() {
            println!("Verifying checksum...");
        }

        let checksum_path = asset_temp_path(temp_dir.path(), &checksum_asset.name)?;
        // The checksum sidecar is fetched through the same CDN and 504s under
        // the same conditions. Retry transient fetch failures here too so a
        // flaky sidecar GET does not get surfaced as an opaque
        // "Checksum not found" / hard failure.
        download_with_retry(
            &checksum_asset.browser_download_url,
            &checksum_path,
            &checksum_asset.name,
            checksum_asset.size,
            MAX_DOWNLOAD_ATTEMPTS,
        )
        .await?;

        let expected_checksum = extract_checksum(&checksum_path, &archive_asset.name).await?;

        // bd-oxxnk: the checksum comes from the same release, so it detects
        // corruption, not tampering. dsr publishes a `.minisig` beside every
        // archive; verify it against the pinned release key and refuse a bad
        // one outright.
        let minisign_verified = match selected.minisign {
            Some(sig_asset) if !skip_verify => {
                if !ctx.is_json() {
                    println!("Verifying signature (minisign)...");
                }
                let sig_path = asset_temp_path(temp_dir.path(), &sig_asset.name)?;
                download_with_retry(
                    &sig_asset.browser_download_url,
                    &sig_path,
                    &sig_asset.name,
                    sig_asset.size,
                    MAX_DOWNLOAD_ATTEMPTS,
                )
                .await?;
                let signature = tokio::fs::read_to_string(&sig_path).await.map_err(|e| {
                    UpdateError::SignatureVerificationFailed(format!(
                        "cannot read {}: {e}",
                        sig_asset.name
                    ))
                })?;
                super::verify::verify_minisign(&archive_path, &signature)?;
                Some(true)
            }
            Some(_) => {
                if !ctx.is_json() {
                    println!(
                        "Warning: skipping minisign verification (--skip-verify); checksum still enforced"
                    );
                }
                None
            }
            None => None,
        };

        let signature_bundle_path = match selected.sigstore {
            Some(sig_asset)
                if should_enforce_signature(true, skip_verify, selected.cosign_available) =>
            {
                if !ctx.is_json() {
                    println!("Verifying signature (sigstore bundle)...");
                }
                let sig_path = asset_temp_path(temp_dir.path(), &sig_asset.name)?;
                download_with_retry(
                    &sig_asset.browser_download_url,
                    &sig_path,
                    &sig_asset.name,
                    sig_asset.size,
                    MAX_DOWNLOAD_ATTEMPTS,
                )
                .await?;
                Some(sig_path)
            }
            Some(_) => {
                // A bundle was published but verification is disabled — either the
                // operator passed --skip-verify or cosign is unavailable on this
                // host. Degrade to a warning; the checksum below is still enforced.
                if !ctx.is_json() {
                    if skip_verify {
                        println!(
                            "Warning: skipping signature verification (--skip-verify); checksum still enforced"
                        );
                    } else {
                        println!(
                            "Warning: cosign not found in PATH; skipping signature verification (checksum still enforced)"
                        );
                    }
                }
                None
            }
            None => {
                if !ctx.is_json() && minisign_verified.is_none() {
                    println!(
                        "Warning: No signature (minisign or sigstore) available; checksum only"
                    );
                }
                None
            }
        };

        let verification = if let Some(bundle_path) = signature_bundle_path.as_deref() {
            verify_checksum_and_signature(&archive_path, &expected_checksum, Some(bundle_path))
                .await?
        } else {
            verify_checksum(&archive_path, &expected_checksum).await?
        };
        (
            verification.checksum_valid,
            verification.signature_valid.or(minisign_verified),
        )
    } else {
        if !ctx.is_json() {
            println!("Warning: No checksum file available for this release asset");
        }
        (false, None)
    };

    Ok(DownloadedRelease {
        archive_path,
        checksum_verified,
        signature_verified,
        version: selected.version,
        _download_dir: temp_dir,
    })
}

/// Maximum number of attempts for a single release-asset download.
const MAX_DOWNLOAD_ATTEMPTS: u32 = 4;

/// Backoff schedule (waited *before* the 2nd, 3rd, and 4th attempts).
///
/// At most 22 seconds of backoff, in addition to at most four 300-second
/// request/body deadlines. Partial-range recovery uses the same attempt budget.
const DOWNLOAD_BACKOFF: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(5),
    Duration::from_secs(15),
];

/// Download a file with retry-and-backoff for transient CDN failures.
///
/// Retries only on RETRYABLE errors (HTTP 5xx — esp. 502/503/504 —, HTTP 429,
/// request timeouts, and connection/reset errors). A rejected resume consumes
/// an attempt before a full GET. Other 4xx, invalid representations and local
/// I/O failures abort immediately. No prefix is reused across invocations.
async fn download_with_retry(
    url: &str,
    dest: &Path,
    asset_name: &str,
    expected_size: u64,
    max_attempts: u32,
) -> Result<(), UpdateError> {
    if max_attempts == 0 {
        return Err(UpdateError::DownloadFailed(
            "No download attempts allowed".to_owned(),
        ));
    }
    let mut download = transport::AssetDownload::new(url, dest, expected_size).await?;
    let mut last_err: Option<UpdateError> = None;

    for attempt in 1..=max_attempts {
        match download.attempt().await {
            Ok(()) => return Ok(()),
            Err(e) if is_transient_error(&e) && attempt < max_attempts => {
                // Backoff indices are 0-based and the schedule may be shorter
                // than the attempt count; fall back to the last entry.
                let wait = DOWNLOAD_BACKOFF
                    .get((attempt - 1) as usize)
                    .copied()
                    .unwrap_or_else(|| DOWNLOAD_BACKOFF[DOWNLOAD_BACKOFF.len() - 1]);
                tracing::warn!(
                    "Download of {asset_name} attempt {attempt}/{max_attempts} failed ({e}); \
                     retrying in {wait:?}"
                );
                last_err = Some(e);
                tokio::time::sleep(wait).await;
            }
            Err(e) => return Err(e),
        }
    }

    // Exhausted retries on a transient error.
    Err(last_err.unwrap_or_else(|| {
        UpdateError::DownloadFailed(format!(
            "Failed to download {asset_name} after {max_attempts} attempts"
        ))
    }))
}

/// Finish the asynchronous file write before another handle verifies its bytes.
/// Tokio's write_all can return with the final blocking write still queued;
/// dropping the handle is not a completion barrier. Flush also reports delayed
/// local errors, which must never be mistaken for a retryable CDN failure.
/// This is reader visibility, not a claim of crash-durable installation.
async fn write_downloaded_bytes(
    file: &mut tokio::fs::File,
    bytes: &[u8],
) -> Result<(), UpdateError> {
    file.write_all(bytes)
        .await
        .map_err(|e| UpdateError::DownloadFailed(format!("Failed to write file: {}", e)))?;
    file.flush().await.map_err(|e| {
        UpdateError::DownloadFailed(format!("Failed to complete file write: {}", e))
    })?;
    Ok(())
}

/// Map a non-success HTTP status to the appropriate `UpdateError`, encoding
/// retryability in the variant choice: retryable → `NetworkError`, terminal →
/// `DownloadFailed`.
fn classify_http_status(status: reqwest::StatusCode) -> UpdateError {
    if is_retryable_status(status) {
        UpdateError::NetworkError(format!("Server returned {status} (transient)"))
    } else {
        UpdateError::DownloadFailed(format!("Server returned {status}"))
    }
}

/// HTTP statuses worth retrying: any 5xx (esp. CDN gateway errors) and
/// 429 Too Many Requests. Notably NOT 404 (asset genuinely absent) or other
/// 4xx (a request the retry can't fix).
fn is_retryable_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error() || status == reqwest::StatusCode::TOO_MANY_REQUESTS
}

/// Check if an error is transient (worth retrying).
///
/// `NetworkError` covers connection/timeout/reset failures and the retryable
/// HTTP statuses classified by [`classify_http_status`]. A `ChecksumMismatch`
/// (binary corruption) or a `DownloadFailed` (404, terminal HTTP status, or
/// local I/O failure) is a hard failure and must NOT be retried.
fn is_transient_error(e: &UpdateError) -> bool {
    matches!(e, UpdateError::NetworkError(_))
}

fn asset_temp_path(temp_dir: &Path, asset_name: &str) -> Result<PathBuf, UpdateError> {
    if !is_safe_asset_name(asset_name) {
        return Err(UpdateError::DownloadFailed(format!(
            "Unsafe release asset name: {}",
            asset_name.escape_debug()
        )));
    }

    Ok(temp_dir.join(asset_name))
}

fn is_safe_asset_name(asset_name: &str) -> bool {
    !asset_name.is_empty()
        && !asset_name.contains('/')
        && !asset_name.contains('\\')
        && !asset_name.contains('\0')
        && Path::new(asset_name)
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

fn archive_asset_candidates(version: &str) -> Vec<String> {
    let version = version.trim_start_matches('v');
    let version_tag = format!("v{version}");
    let extension = current_release_archive_extension();
    let mut candidates = Vec::new();

    for target in current_release_targets() {
        candidates.push(format!("rch-{version_tag}-{target}{extension}"));
        candidates.push(format!("rch-{target}{extension}"));
    }

    candidates.dedup();
    candidates
}

fn find_archive_asset<'a>(
    assets: &'a [ReleaseAsset],
    version: &str,
) -> Result<&'a ReleaseAsset, UpdateError> {
    for candidate in archive_asset_candidates(version) {
        if let Some(asset) = assets.iter().find(|asset| asset.name == candidate) {
            return Ok(asset);
        }
    }

    // The RABS sidecar shares the target triple, extension and signing key.
    // Only the explicit RCH candidates above identify a core update.
    Err(UpdateError::UnsupportedPlatform(format!(
        "{} (release assets: {})",
        current_target(),
        current_release_targets().join(", ")
    )))
}

fn find_checksum_asset<'a>(
    assets: &'a [ReleaseAsset],
    archive_asset: &ReleaseAsset,
) -> Option<&'a ReleaseAsset> {
    let checksum_candidates = [
        format!("{}.sha256", archive_asset.name),
        "SHA256SUMS".to_string(),
        "checksums.txt".to_string(),
    ];

    checksum_candidates
        .iter()
        .find_map(|name| assets.iter().find(|asset| asset.name == *name))
}

/// Extract checksum for a specific file from a checksum file.
async fn extract_checksum(checksum_file: &Path, filename: &str) -> Result<String, UpdateError> {
    let content = tokio::fs::read_to_string(checksum_file)
        .await
        .map_err(|e| UpdateError::DownloadFailed(format!("Failed to read checksum file: {}", e)))?;

    let sidecar = checksum_file
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".sha256"))
        == Some(filename);
    parse_checksum_manifest(&content, filename, sidecar).map(str::to_owned)
}

// The verifier compares the returned digest with the downloaded bytes. Here
// we bind exactly one record to the selected filename. Only a per-file
// sidecar can omit its name, and it must have exactly one nonempty record.
fn parse_checksum_manifest<'a>(
    content: &'a str,
    filename: &str,
    sidecar: bool,
) -> Result<&'a str, UpdateError> {
    let mut found = None;
    for line in content
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        let mut parts = line.split_whitespace();
        let Some(checksum) = parts.next() else {
            continue;
        };
        let matches = match parts.next() {
            // sha256sum -b prefixes the path with '*'. Keep support for both
            // Unix and Windows directory prefixes in consolidated manifests.
            Some(file) => {
                let path = file.strip_prefix('*').unwrap_or(file);
                path.rsplit(['/', '\\']).next() == Some(filename)
            }
            None => sidecar,
        };
        if !matches && !sidecar {
            continue;
        }
        if !matches || parts.next().is_some() || found.is_some() {
            return Err(UpdateError::DownloadFailed(format!(
                "Malformed or ambiguous checksum for {filename}"
            )));
        }
        found = Some(checksum);
    }
    found.ok_or_else(|| UpdateError::DownloadFailed(format!("Checksum not found for {filename}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // The same independently generated, throwaway-key fixture as verify.rs.
    // Never replace the production pinned key or relax the signature parser.
    const SIGNED_PAYLOAD: &[u8] = b"rch minisign test payload v1\n";
    const FIXTURE_KEY: &str = "RWTZPaZ0gaEhqMa/pPZEdaALWkxxAm/EtQzB6egPldD4Uh1cCRlw/b0w";
    const FIXTURE_SIGNATURE: &str = "untrusted comment: signature from minisign secret key\n\
RUTZPaZ0gaEhqDSXunnChY49+8G9WeMdP7wwnCG9s382LwYf7h09hfwypAG0pKwYrhcX+N1Ujyzv1r4ZpRClO4To6jTL1DR1ewo=\n\
trusted comment: rch test fixture\n\
xfmvGjlaWGXfdNKtFwBNm45V0V6VPZ3lLFhIzfLmQ7xUjPzacD1iHPC0MO2oczUBCt2gAZtoGnuQMxpswMpMCw==\n";

    #[test]
    fn signature_handoff_waits_for_the_actual_file_write() {
        use std::future::Future;
        use std::task::Poll;

        // Own the runtime and its sole blocking thread: no timing race, global
        // environment mutation, worker access, or dependency on host load.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            for complete_write in [false, true] {
                let directory = TempDir::new().unwrap();
                let path = directory.path().join("release.minisig");
                let mut file = tokio::fs::File::from_std(std::fs::File::create(&path).unwrap());
                let (release, held) = std::sync::mpsc::channel();
                let (ready, started) = tokio::sync::oneshot::channel();
                let blocker = tokio::task::spawn_blocking(move || {
                    ready.send(()).unwrap();
                    held.recv_timeout(Duration::from_secs(10))
                });
                started.await.unwrap();

                let mut write = Box::pin(async {
                    if complete_write {
                        write_downloaded_bytes(&mut file, FIXTURE_SIGNATURE.as_bytes()).await
                    } else {
                        // Exact old handoff as a negative control. Tokio may
                        // acknowledge the buffer before its file write runs.
                        file.write_all(FIXTURE_SIGNATURE.as_bytes())
                            .await
                            .map_err(|error| UpdateError::DownloadFailed(error.to_string()))
                    }
                });
                let polled = std::future::poll_fn(|cx| Poll::Ready(write.as_mut().poll(cx))).await;
                let was_pending = polled.is_pending();
                let before = std::fs::read(&path).unwrap();
                // Release before assertions so failures cannot strand a task.
                release.send(()).unwrap();
                let result = match polled {
                    Poll::Ready(result) => result,
                    Poll::Pending => write.as_mut().await,
                };
                drop(write);
                blocker.await.unwrap().unwrap();
                // Drain the deliberately unsafe old control before teardown.
                file.flush().await.unwrap();
                result.unwrap();
                assert_eq!(was_pending, complete_write);
                assert!(before.is_empty(), "the held write must not have run");
                let completed = std::fs::read_to_string(&path).unwrap();
                assert_eq!(completed, FIXTURE_SIGNATURE);
                let signature = minisign_verify::Signature::decode(&completed).unwrap();
                let key = minisign_verify::PublicKey::from_base64(FIXTURE_KEY).unwrap();
                key.verify(SIGNED_PAYLOAD, &signature, false).unwrap();
                assert!(key.verify(b"modified payload", &signature, false).is_err());
                if !complete_write {
                    assert!(
                        minisign_verify::Signature::decode(std::str::from_utf8(&before).unwrap())
                            .is_err()
                    );
                }
            }
        });
    }

    #[tokio::test]
    async fn delayed_local_write_failure_is_not_success_or_retryable() {
        let directory = TempDir::new().unwrap();
        let path = directory.path().join("read-only-handle");
        std::fs::write(&path, b"preserve existing bytes").unwrap();
        // A read-only descriptor deterministically fails its queued write,
        // including when the tests run as root. No permission-bit assumption.
        let mut file = tokio::fs::File::from_std(std::fs::File::open(&path).unwrap());
        let error = write_downloaded_bytes(&mut file, FIXTURE_SIGNATURE.as_bytes())
            .await
            .unwrap_err();
        assert!(matches!(error, UpdateError::DownloadFailed(_)));
        assert!(!is_transient_error(&error));
        assert_eq!(std::fs::read(&path).unwrap(), b"preserve existing bytes");
    }

    #[tokio::test]
    async fn completed_download_writes_are_immediately_visible_at_buffer_boundaries() {
        let directory = TempDir::new().unwrap();
        for length in [0, 1, 4095, 4096, 4097, 131_073] {
            let path = directory.path().join(format!("asset-{length}"));
            let mut file = tokio::fs::File::from_std(std::fs::File::create(&path).unwrap());
            file.set_max_buf_size(4096);
            let bytes: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
            write_downloaded_bytes(&mut file, &bytes).await.unwrap();
            // Deliberately use a different synchronous reader with no runtime
            // yield/flush between return and verification.
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
    }

    #[test]
    fn signature_enforced_only_with_bundle_cosign_and_no_skip() {
        // Full enforcement: a bundle is published, no --skip-verify, cosign present.
        assert!(should_enforce_signature(true, false, true));
        // No bundle published -> nothing to enforce.
        assert!(!should_enforce_signature(false, false, true));
        // Operator opted out with --skip-verify.
        assert!(!should_enforce_signature(true, true, true));
        // cosign unavailable (e.g. the worker fleet) -> degrade to checksum-only.
        assert!(!should_enforce_signature(true, false, false));
    }

    fn test_asset(name: &str) -> ReleaseAsset {
        ReleaseAsset {
            name: name.to_string(),
            browser_download_url: format!("https://example.invalid/{name}"),
            size: 1,
            content_type: "application/octet-stream".to_string(),
        }
    }

    #[tokio::test]
    async fn test_extract_checksum_standard_format() {
        let temp = TempDir::new().unwrap();
        let checksum_file = temp.path().join("checksums.txt");

        std::fs::write(
            &checksum_file,
            "abc123  rch-v0.1.0-linux.tar.gz\ndef456  rch-v0.1.0-darwin.tar.gz",
        )
        .unwrap();

        let result =
            extract_checksum(&checksum_file.to_path_buf(), "rch-v0.1.0-linux.tar.gz").await;
        assert_eq!(result.unwrap(), "abc123");
    }

    #[tokio::test]
    async fn test_extract_checksum_not_found() {
        let temp = TempDir::new().unwrap();
        let checksum_file = temp.path().join("checksums.txt");

        std::fs::write(&checksum_file, "abc123  other-file.tar.gz").unwrap();

        let result =
            extract_checksum(&checksum_file.to_path_buf(), "rch-v0.1.0-linux.tar.gz").await;
        assert!(result.is_err());
    }

    #[test]
    fn test_is_transient_error() {
        assert!(is_transient_error(&UpdateError::NetworkError(
            "timeout".to_string()
        )));
        assert!(!is_transient_error(&UpdateError::ChecksumMismatch {
            expected: "a".to_string(),
            actual: "b".to_string()
        }));
    }

    #[test]
    fn test_is_retryable_status_classifier() {
        use reqwest::StatusCode;

        // Transient: all 5xx (esp. CDN gateway errors) and 429.
        assert!(is_retryable_status(StatusCode::BAD_GATEWAY)); // 502
        assert!(is_retryable_status(StatusCode::SERVICE_UNAVAILABLE)); // 503
        assert!(is_retryable_status(StatusCode::GATEWAY_TIMEOUT)); // 504
        assert!(is_retryable_status(StatusCode::INTERNAL_SERVER_ERROR)); // 500
        assert!(is_retryable_status(StatusCode::TOO_MANY_REQUESTS)); // 429

        // Terminal: 404 (asset missing) and other 4xx must NOT be retried.
        assert!(!is_retryable_status(StatusCode::NOT_FOUND)); // 404
        assert!(!is_retryable_status(StatusCode::FORBIDDEN)); // 403
        assert!(!is_retryable_status(StatusCode::BAD_REQUEST)); // 400
        assert!(!is_retryable_status(StatusCode::UNAUTHORIZED)); // 401
    }

    #[test]
    fn test_classify_http_status_maps_to_retryable_variant() {
        use reqwest::StatusCode;

        // 504 → NetworkError (transient → retried).
        let e = classify_http_status(StatusCode::GATEWAY_TIMEOUT);
        assert!(
            matches!(e, UpdateError::NetworkError(_)),
            "504 should be a retryable NetworkError, got {e:?}"
        );
        assert!(is_transient_error(&e));

        // 429 → NetworkError (transient → retried).
        let e = classify_http_status(reqwest::StatusCode::TOO_MANY_REQUESTS);
        assert!(is_transient_error(&e));

        // 404 → DownloadFailed (terminal → NOT retried).
        let e = classify_http_status(StatusCode::NOT_FOUND);
        assert!(
            matches!(e, UpdateError::DownloadFailed(_)),
            "404 should be a terminal DownloadFailed, got {e:?}"
        );
        assert!(!is_transient_error(&e));
    }

    #[test]
    fn test_checksum_mismatch_is_not_transient() {
        // A checksum MISMATCH (corrupt binary) must be a hard failure, distinct
        // from a transient sidecar FETCH failure (NetworkError).
        let mismatch = UpdateError::ChecksumMismatch {
            expected: "aaaa".to_string(),
            actual: "bbbb".to_string(),
        };
        assert!(!is_transient_error(&mismatch));

        let fetch_504 = classify_http_status(reqwest::StatusCode::GATEWAY_TIMEOUT);
        assert!(is_transient_error(&fetch_504));
    }

    #[test]
    fn test_download_backoff_is_bounded() {
        let total: Duration = DOWNLOAD_BACKOFF.iter().copied().sum();
        // 4 attempts => 3 waits; keep total bounded (~22s here, < 45s budget).
        assert_eq!(DOWNLOAD_BACKOFF.len() as u32, MAX_DOWNLOAD_ATTEMPTS - 1);
        assert!(
            total <= Duration::from_secs(45),
            "cumulative backoff {total:?} exceeds the ~45s budget"
        );
    }

    #[tokio::test]
    async fn test_download_with_retry_does_not_retry_terminal_error() {
        // A 404 from a bogus host resolves quickly via DownloadFailed and must
        // abort on the first attempt rather than burning the backoff budget.
        // We can't hit a real 404 offline, but an unresolvable host yields a
        // NetworkError (transient) — so instead assert the classifier path:
        // terminal DownloadFailed short-circuits.
        let terminal = UpdateError::DownloadFailed("Server returned 404 Not Found".to_string());
        assert!(!is_transient_error(&terminal));
    }

    #[test]
    fn test_asset_temp_path_accepts_plain_filename() {
        let temp = TempDir::new().unwrap();
        let name = "rch-v1.0.0-x86_64-unknown-linux-musl.tar.gz";

        let path = asset_temp_path(temp.path(), name).unwrap();

        assert_eq!(path, temp.path().join(name));
    }

    #[test]
    fn test_asset_temp_path_rejects_path_like_names() {
        let temp = TempDir::new().unwrap();

        for name in [
            "",
            ".",
            "..",
            "../rch.tar.gz",
            "release/rch.tar.gz",
            "release\\rch.tar.gz",
            "/tmp/rch.tar.gz",
            "rch.tar.gz\0.sha256",
        ] {
            let result = asset_temp_path(temp.path(), name);
            assert!(
                matches!(result, Err(UpdateError::DownloadFailed(_))),
                "expected {name:?} to be rejected"
            );
        }
    }

    #[test]
    fn test_update_download_dir_is_unique_and_scoped_to_temp() {
        let first = UpdateDownloadDir::new();
        let second = UpdateDownloadDir::new();

        assert_ne!(first.path(), second.path());
        assert!(first.path().starts_with(std::env::temp_dir()));
        assert!(second.path().starts_with(std::env::temp_dir()));
        assert!(
            first
                .path()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("rch-update-")
        );
    }

    #[test]
    fn test_update_download_dir_cleans_on_drop() {
        let path = {
            let dir = UpdateDownloadDir::new();
            std::fs::create_dir(dir.path()).unwrap();
            std::fs::write(dir.path().join("archive.tar.gz"), "partial download").unwrap();
            dir.path().to_path_buf()
        };

        assert!(
            !path.exists(),
            "download temp directory should be removed when release handle is dropped"
        );
    }

    #[tokio::test]
    async fn test_extract_checksum_single_file() {
        // Test single checksum (no filename, just hash)
        let temp = TempDir::new().unwrap();
        let checksum_file = temp.path().join("rch.tar.gz.sha256");

        // Some checksum files contain just the hash
        std::fs::write(&checksum_file, "abc123def456\n").unwrap();

        let result = extract_checksum(&checksum_file.to_path_buf(), "rch.tar.gz").await;
        assert_eq!(result.unwrap(), "abc123def456");
    }

    #[tokio::test]
    async fn test_extract_checksum_with_path_prefix() {
        let temp = TempDir::new().unwrap();
        let checksum_file = temp.path().join("checksums.txt");

        // Some checksums have path prefixes like ./release/
        std::fs::write(
            &checksum_file,
            "abc123  ./release/rch-v0.1.0-linux.tar.gz\ndef456  ./release/rch-v0.1.0-darwin.tar.gz",
        )
        .unwrap();

        let result =
            extract_checksum(&checksum_file.to_path_buf(), "rch-v0.1.0-linux.tar.gz").await;
        assert_eq!(result.unwrap(), "abc123");
    }

    #[tokio::test]
    async fn test_extract_checksum_rejects_nondelimited_suffix() {
        // Regression: `ends_with("/foo")` on "baz-foo" would have
        // rejected, but `ends_with("foo")` would have matched. More
        // critically, raw suffix matching on the path column (without
        // basename normalisation) permits lines whose filename column is
        // a concatenation like `pfxrch-v0.1.0-linux.tar.gz` to spoof a
        // match. The basename comparison enforces the separator
        // requirement correctly.
        let temp = TempDir::new().unwrap();
        let checksum_file = temp.path().join("checksums.txt");

        std::fs::write(
            &checksum_file,
            // First line's filename column does NOT have a separator
            // before the target name — it's a concatenation. It must not
            // match on basename lookup.
            "ATTACKER_HASH  pfxrch-v0.1.0-linux.tar.gz\n\
             LEGIT_HASH  rch-v0.1.0-linux.tar.gz\n",
        )
        .unwrap();

        let result =
            extract_checksum(&checksum_file.to_path_buf(), "rch-v0.1.0-linux.tar.gz").await;
        assert_eq!(
            result.unwrap(),
            "LEGIT_HASH",
            "non-delimited suffix must not satisfy basename match"
        );
    }

    #[tokio::test]
    async fn test_extract_checksum_windows_backslash_basename() {
        // Windows-style manifests may use backslash separators. We match
        // the final path component regardless of separator style.
        let temp = TempDir::new().unwrap();
        let checksum_file = temp.path().join("checksums.txt");

        std::fs::write(
            &checksum_file,
            "winhash  release\\rch-v0.1.0-x86_64-pc-windows-msvc.zip\n",
        )
        .unwrap();

        let result = extract_checksum(
            &checksum_file.to_path_buf(),
            "rch-v0.1.0-x86_64-pc-windows-msvc.zip",
        )
        .await;
        assert_eq!(result.unwrap(), "winhash");
    }

    #[test]
    fn test_is_transient_error_comprehensive() {
        // Network errors are transient
        assert!(is_transient_error(&UpdateError::NetworkError(
            "connection reset".to_string()
        )));
        assert!(is_transient_error(&UpdateError::NetworkError(
            "timeout".to_string()
        )));

        // Other errors are not transient
        assert!(!is_transient_error(&UpdateError::DownloadFailed(
            "404".to_string()
        )));
        assert!(!is_transient_error(&UpdateError::InstallFailed(
            "permission denied".to_string()
        )));
        assert!(!is_transient_error(&UpdateError::LockHeld));
        assert!(!is_transient_error(&UpdateError::NoBackupAvailable));
        assert!(!is_transient_error(&UpdateError::InvalidVersion(
            "bad".to_string()
        )));
        assert!(!is_transient_error(&UpdateError::UnsupportedPlatform(
            "unknown".to_string()
        )));
    }

    #[tokio::test]
    async fn test_extract_checksum_multiline_format() {
        let temp = TempDir::new().unwrap();
        let checksum_file = temp.path().join("SHA256SUMS");

        // Test typical SHA256SUMS format with multiple entries
        std::fs::write(
            &checksum_file,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  rch-linux-amd64.tar.gz\n\
             d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592  rch-darwin-amd64.tar.gz\n\
             9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  rch-linux-arm64.tar.gz",
        )
        .unwrap();

        let result =
            extract_checksum(&checksum_file.to_path_buf(), "rch-darwin-amd64.tar.gz").await;
        assert_eq!(
            result.unwrap(),
            "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        );
    }

    #[tokio::test]
    async fn test_extract_checksum_no_false_positive_suffix_match() {
        let temp = TempDir::new().unwrap();
        let checksum_file = temp.path().join("checksums.txt");

        // Test that "foo-rch.tar.gz" doesn't match when looking for "rch.tar.gz"
        std::fs::write(&checksum_file, "abc123  foo-rch.tar.gz\ndef456  rch.tar.gz").unwrap();

        let result = extract_checksum(&checksum_file.to_path_buf(), "rch.tar.gz").await;
        // Should match the exact "rch.tar.gz", not "foo-rch.tar.gz"
        assert_eq!(result.unwrap(), "def456");
    }

    #[tokio::test]
    async fn test_extract_checksum_path_prefix_with_slash() {
        let temp = TempDir::new().unwrap();
        let checksum_file = temp.path().join("checksums.txt");

        // Test that path prefixes with / work correctly
        std::fs::write(
            &checksum_file,
            "abc123  release/rch.tar.gz\ndef456  other/foo-rch.tar.gz",
        )
        .unwrap();

        let result = extract_checksum(&checksum_file.to_path_buf(), "rch.tar.gz").await;
        assert_eq!(result.unwrap(), "abc123");
    }

    #[tokio::test]
    async fn test_extract_checksum_suffix_only_should_fail() {
        let temp = TempDir::new().unwrap();
        let checksum_file = temp.path().join("checksums.txt");

        // If only "foo-rch.tar.gz" exists, looking for "rch.tar.gz" should fail
        std::fs::write(&checksum_file, "abc123  foo-rch.tar.gz").unwrap();

        let result = extract_checksum(&checksum_file.to_path_buf(), "rch.tar.gz").await;
        assert!(result.is_err());
    }

    #[test]
    fn test_archive_asset_candidates_include_static_linux_release_names() {
        let candidates = archive_asset_candidates("1.0.13");
        if std::env::consts::OS == "linux" && std::env::consts::ARCH == "x86_64" {
            assert!(
                candidates.contains(&"rch-v1.0.13-x86_64-unknown-linux-musl.tar.gz".to_string())
            );
            assert!(candidates.contains(&"rch-linux-x86_64.tar.gz".to_string()));
        }
    }

    #[test]
    fn test_find_archive_asset_matches_musl_release_for_linux_gnu_host() {
        if !(std::env::consts::OS == "linux" && std::env::consts::ARCH == "x86_64") {
            return;
        }

        let assets = vec![
            test_asset("rch-v1.0.13-x86_64-unknown-linux-musl.tar.gz"),
            test_asset("rch-v1.0.13-aarch64-apple-darwin.tar.gz"),
        ];

        let archive = find_archive_asset(&assets, "1.0.13").unwrap();
        assert_eq!(archive.name, "rch-v1.0.13-x86_64-unknown-linux-musl.tar.gz");
    }

    #[test]
    fn test_find_archive_asset_falls_back_to_unversioned_alias() {
        let assets = vec![test_asset(&format!(
            "rch-{}{}",
            current_release_targets().last().unwrap(),
            current_release_archive_extension()
        ))];

        let archive = find_archive_asset(&assets, "1.0.13").unwrap();
        assert_eq!(archive.name, assets[0].name);
    }

    #[test]
    fn update_rejects_sidecars_stale_releases_and_target_substrings() {
        let target = current_target();
        let ext = current_release_archive_extension();
        let mut assets = vec![
            test_asset(&format!("rabs-v2.1.44-{target}{ext}")),
            test_asset(&format!("rch-v2.1.43-{target}{ext}")),
            test_asset(&format!("rch-v2.1.44-{target}-symbols{ext}")),
            test_asset(&format!("other-rch-v2.1.44-{target}{ext}")),
        ];
        assert!(matches!(
            find_archive_asset(&assets, "2.1.44"),
            Err(UpdateError::UnsupportedPlatform(_))
        ));
        let core = format!("rch-v2.1.44-{target}{ext}");
        assets.push(test_asset(&core));
        assert_eq!(find_archive_asset(&assets, "v2.1.44").unwrap().name, core);
    }

    #[test]
    fn checksum_records_are_bound_to_one_selected_archive() {
        let name = "rch.tar.gz";
        assert_eq!(
            parse_checksum_manifest("other  rabs.tar.gz\r\nhash *./rch.tar.gz\r\n", name, false)
                .unwrap(),
            "hash"
        );
        assert_eq!(
            parse_checksum_manifest("hash\n\n", name, true).unwrap(),
            "hash"
        );
        for (contents, sidecar) in [
            ("hash", false),
            ("hash  rch.tar.gz\nother  *rch.tar.gz", false),
            ("hash  rch.tar.gz extra", false),
            ("hash  rch.tar.gz\nother  rabs.tar.gz", true),
            ("hash  rabs.tar.gz", true),
            ("hash\nhash", true),
        ] {
            assert!(parse_checksum_manifest(contents, name, sidecar).is_err());
        }
    }

    #[test]
    fn test_find_checksum_asset_prefers_per_asset_then_manifest() {
        let archive = test_asset("rch-v1.0.13-x86_64-unknown-linux-musl.tar.gz");
        let per_asset_checksum = test_asset("rch-v1.0.13-x86_64-unknown-linux-musl.tar.gz.sha256");
        let manifest = test_asset("SHA256SUMS");
        let assets = vec![
            archive.clone(),
            manifest.clone(),
            per_asset_checksum.clone(),
        ];

        let selected = find_checksum_asset(&assets, &archive).unwrap();
        assert_eq!(selected.name, per_asset_checksum.name);

        let assets = vec![archive.clone(), manifest.clone()];
        let selected = find_checksum_asset(&assets, &archive).unwrap();
        assert_eq!(selected.name, manifest.name);
    }
}
