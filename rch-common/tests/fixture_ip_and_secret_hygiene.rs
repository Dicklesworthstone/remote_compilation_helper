//! Security and text-hygiene guard for tracked fixtures, dashboard sources,
//! scripts, examples, site sources, and docs (`bd-n1h4k`, `bd-quup1`).
//!
//! Ensures public repository files never leak:
//! - real production worker IPs or Tailscale host addresses outside the RFC 6598
//!   placeholder block (`100.64.0.0/24`),
//! - private operator SSH key filenames (`_ssh_key.pem`, `contabo_`, `je_ovh_`),
//! - real Contabo VPS hostnames (`vmi[0-9]{5,}`) or operator deployment URLs
//!   (`rch-fleet.vercel.app`) in fixtures/dashboard/scripts/site sources,
//! - literal raw NUL (`0x00`) bytes in tracked text source files.

use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("rch-common sits one level below workspace root")
        .to_path_buf()
}

fn is_allowed_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _d] = ip.octets();
    // Unspecified & loopback
    if a == 0 || a == 127 {
        return true;
    }
    // RFC 1918 private ranges
    if a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168) {
        return true;
    }
    // RFC 5737 documentation ranges: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
    if (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
    {
        return true;
    }
    // RFC 6598 synthetic placeholder subnet only (100.64.0.0/24); real Tailscale
    // host allocations outside 100.64.0.x are rejected so live tailnet IPs
    // cannot leak into public fixtures.
    if a == 100 && b == 64 && c == 0 {
        return true;
    }
    false
}

const FORBIDDEN_KEY_MARKERS: &[&str] = &["_ssh_key.pem", "contabo_", "je_ovh_"];
const FORBIDDEN_OPERATOR_URLS: &[&str] = &["rch-fleet.vercel.app"];

fn is_text_source_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name == ".env.example" {
        return true;
    }
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some(
            "rs" | "js"
                | "mjs"
                | "cjs"
                | "ts"
                | "tsx"
                | "sh"
                | "toml"
                | "md"
                | "yaml"
                | "yml"
                | "json"
        )
    )
}

/// Scan raw file bytes for literal `0x00` NUL bytes in text sources.
fn scan_bytes_for_nul(label: &str, bytes: &[u8]) -> Vec<String> {
    let mut findings = Vec::new();
    let mut line_no = 1usize;
    for (offset, &b) in bytes.iter().enumerate() {
        if b == b'\n' {
            line_no += 1;
        } else if b == 0 {
            findings.push(format!(
                "{label}:{line_no}: literal raw NUL byte (0x00) at byte offset 0x{offset:x}"
            ));
        }
    }
    findings
}

/// Scan text for leaked Contabo VPS hostnames (`vmi[0-9]{5,}`) or operator deployment URLs.
fn scan_text_for_operator_hostnames(label: &str, text: &str) -> Vec<String> {
    let mut findings = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let lower = line.to_ascii_lowercase();
        for url in FORBIDDEN_OPERATOR_URLS {
            if lower.contains(url) {
                findings.push(format!(
                    "{label}:{line_no}: hardcoded operator deployment URL {url:?}"
                ));
            }
        }
        let bytes = lower.as_bytes();
        let mut i = 0;
        while i + 8 <= bytes.len() {
            if &bytes[i..i + 3] == b"vmi"
                && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
            {
                let mut j = i + 3;
                while j < bytes.len() && bytes[j].is_ascii_digit() {
                    j += 1;
                }
                let digit_count = j - (i + 3);
                let end_ok =
                    j == bytes.len() || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_');
                if digit_count >= 5 && end_ok {
                    findings.push(format!(
                        "{label}:{line_no}: leaked Contabo VPS hostname {:?}",
                        &line[i..j]
                    ));
                    i = j;
                    continue;
                }
            }
            i += 1;
        }
    }
    findings
}

/// Extract dotted-quad IPv4 tokens bounded by non-alphanumeric / non-dot chars
/// (skipping 4-part version strings prefixed with `v` or preceded by a dot).
fn scan_text_for_violations(label: &str, text: &str, check_ipv4: bool) -> Vec<String> {
    let mut findings = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let lower = line.to_ascii_lowercase();
        for marker in FORBIDDEN_KEY_MARKERS {
            if lower.contains(marker) {
                findings.push(format!(
                    "{label}:{line_no}: forbidden operator key marker {marker:?}"
                ));
            }
        }
        if !check_ipv4 {
            continue;
        }
        let bytes = line.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if !bytes[i].is_ascii_digit() {
                i += 1;
                continue;
            }
            let start = i;
            // Preceding character must not be alphanumeric, `_`, `-`, or `.`
            // (avoids semver/OID/timestamp fragments like `v1.2.3.4`).
            if start > 0 {
                let prev = bytes[start - 1];
                if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'.' {
                    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                        i += 1;
                    }
                    continue;
                }
            }
            while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
                i += 1;
            }
            let end = i;
            if end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                continue;
            }
            let token = &line[start..end];
            if token.bytes().filter(|&b| b == b'.').count() == 3
                && let Ok(ip) = token.parse::<Ipv4Addr>()
                && !is_allowed_ipv4(ip)
            {
                findings.push(format!(
                    "{label}:{line_no}: disallowed non-documentation IPv4 literal {ip}"
                ));
            }
        }
    }
    findings
}

fn collect_paths(target: &Path, out: &mut Vec<PathBuf>) {
    if target.is_file() {
        out.push(target.to_path_buf());
        return;
    }
    let Ok(entries) = fs::read_dir(target) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if matches!(
            name.to_str(),
            Some("target" | "node_modules" | ".git" | "dist" | "__pycache__")
        ) {
            continue;
        }
        if path.is_dir() {
            collect_paths(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

#[test]
fn fixture_ip_and_secret_hygiene_test() {
    let root = workspace_root();

    // RCH's default `transfer.exclude_patterns` intentionally excludes `.env.*` so local
    // secrets never transfer to remote workers. Inside an RCH remote worker mirror, any
    // pre-existing `dashboard/.env.example` is stale mirror residue rather than the caller's
    // working tree, so only scan `dashboard/.env.example` outside remote RCH mirrors and
    // record `env_example_scanned` explicitly in the structured JSONL summary.
    let in_rch_remote_mirror = option_env!("RCH_BUILD_SOURCE").is_some()
        || std::env::var_os("RCH_BUILD_SOURCE").is_some()
        || std::env::var_os("CARGO_TARGET_DIR")
            .is_some_and(|v| v.to_string_lossy().contains(".rch-target-"));
    let scan_env_example = !in_rch_remote_mirror;

    // 1. IPv4 + private operator key marker scan (expanded to cover dashboard source/tools/config & scripts).
    let mut ip_files = Vec::new();
    for rel in [
        "tests",
        "dashboard/src",
        "dashboard/tools",
        "dashboard/tests",
        "dashboard/api",
        "dashboard/README.md",
        "examples",
        "docs",
        "scripts",
    ] {
        collect_paths(&root.join(rel), &mut ip_files);
    }
    if scan_env_example {
        collect_paths(&root.join("dashboard/.env.example"), &mut ip_files);
    }
    ip_files.sort();
    ip_files.dedup();
    assert!(
        !ip_files.is_empty(),
        "hygiene guard must scan real workspace fixture/dashboard/script/doc directories"
    );

    let mut ip_key_findings = Vec::new();
    for path in &ip_files {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .display()
            .to_string();
        // Legacy `.py` tests in `scripts/tests/` intentionally test rejecting public DNS `8.8.8.8`;
        // still scan them for operator key markers, and scan all non-Python files for both IPv4 & keys.
        let check_ipv4 = path.extension().and_then(|e| e.to_str()) != Some("py");
        ip_key_findings.extend(scan_text_for_violations(&rel, &content, check_ipv4));
    }

    // 2. Contabo VPS hostnames & hardcoded operator deployment URLs in fixtures/dashboard/scripts/site.
    let mut host_files = Vec::new();
    for rel in [
        "tests",
        "dashboard/src",
        "dashboard/tools",
        "dashboard/tests",
        "dashboard/api",
        "dashboard/README.md",
        "examples",
        "scripts",
        "site/src",
    ] {
        collect_paths(&root.join(rel), &mut host_files);
    }
    if scan_env_example {
        collect_paths(&root.join("dashboard/.env.example"), &mut host_files);
    }
    host_files.sort();
    host_files.dedup();

    let mut host_findings = Vec::new();
    for path in &host_files {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .display()
            .to_string();
        host_findings.extend(scan_text_for_operator_hostnames(&rel, &content));
    }

    // 3. Raw NUL byte (`0x00`) guard across tracked text sources.
    let mut nul_files = Vec::new();
    for rel in [
        "dashboard/src",
        "dashboard/tools",
        "dashboard/tests",
        "dashboard/api",
        "dashboard/README.md",
        "tests",
        "examples",
        "docs",
        "scripts",
        "site/src",
        "rch-common/src",
        "rch-common/tests",
        "rch/src",
        "rch/tests",
        "rchd/src",
        "rchd/tests",
        "rch-wkr/src",
        "rch-wkr/tests",
        "rch-hook/src",
        "rch-hook/tests",
        "rch-telemetry/src",
    ] {
        collect_paths(&root.join(rel), &mut nul_files);
    }
    if scan_env_example {
        collect_paths(&root.join("dashboard/.env.example"), &mut nul_files);
    }
    nul_files.sort();
    nul_files.dedup();

    let mut nul_findings = Vec::new();
    let mut nul_scanned = 0usize;
    for path in &nul_files {
        if !is_text_source_file(path) {
            continue;
        }
        let Ok(bytes) = fs::read(path) else {
            continue;
        };
        nul_scanned += 1;
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(path)
            .display()
            .to_string();
        nul_findings.extend(scan_bytes_for_nul(&rel, &bytes));
    }
    assert!(
        nul_scanned > 0,
        "NUL-byte text-source guard must scan real workspace source files"
    );

    let failed = ip_key_findings.len() + host_findings.len() + nul_findings.len();
    let summary = serde_json::json!({
        "suite": "fixture_ip_and_secret_hygiene",
        "passed": usize::from(failed == 0),
        "failed": failed,
        "ip_key_findings": ip_key_findings.len(),
        "leaked_hostnames_found": host_findings.len(),
        "nul_bytes_found": nul_findings.len(),
        "env_example_scanned": scan_env_example,
        "files_scanned": {
            "ip_and_keys": ip_files.len(),
            "hostnames": host_files.len(),
            "nul_text_sources": nul_scanned,
        }
    });
    println!("{summary}");

    let mut all_findings = Vec::new();
    all_findings.extend(ip_key_findings);
    all_findings.extend(host_findings);
    all_findings.extend(nul_findings);

    assert!(
        all_findings.is_empty(),
        "Found hygiene violations (disallowed IPs, operator keys/hostnames/URLs, or raw NUL bytes):\n{}",
        all_findings.join("\n")
    );
}

#[test]
fn fixture_hygiene_scanner_rejects_planted_leaks_and_allows_rfc_ranges() {
    // Planted negatives: public IPv4, live Tailscale IP, non-placeholder 100.64.1.x, operator PEM filenames
    let planted = concat!(
        "host = \"209.145.54.164\"\n",
        "api = \"http://100.90.148.85:9101\"\n",
        "RCH_DASH_DISPATCHERS='host-a=100.64.1.2:9101'\n",
        "identity_file = \"~/.ssh/contabo_new_baremetal_box.pem\"\n",
        "identity_file = \"~/.ssh/je_ovh_ssh_key.pem\"\n",
    );
    let hits = scan_text_for_violations("planted.toml", planted, true);
    assert_eq!(
        hits.len(),
        6,
        "expected 3 IP hits + 3 key marker hits, got: {hits:?}"
    );

    // Planted negatives: raw NUL byte in JS source
    let planted_nul = b"const key = `${p.on}\x00${p.action}`;\n";
    let nul_hits = scan_bytes_for_nul("dashboard/src/problems.js", planted_nul);
    assert_eq!(
        nul_hits.len(),
        1,
        "expected 1 raw NUL byte hit, got: {nul_hits:?}"
    );
    assert!(
        nul_hits[0].contains("byte offset 0x14"),
        "expected exact offset diagnostic, got: {}",
        nul_hits[0]
    );

    // Clean JS escape `\x00` must pass cleanly
    let clean_escape = br"const key = `${p.on}\x00${p.action}`;";
    assert!(
        scan_bytes_for_nul("dashboard/src/problems.js", clean_escape).is_empty(),
        "ASCII \\x00 escape sequence must not trigger raw NUL guard"
    );

    // Planted negatives: leaked Contabo VPS hostname and operator Vercel URL
    let planted_hosts = concat!(
        "const url = 'https://rch-fleet.vercel.app/';\n",
        "msg: 'Worker vmi1293453 pressure'\n",
        "WORKER=vmi1152480\n",
    );
    let host_hits = scan_text_for_operator_hostnames("dashboard/tests/planted.mjs", planted_hosts);
    assert_eq!(
        host_hits.len(),
        3,
        "expected 1 Vercel URL hit + 2 Contabo vmi* hostname hits, got: {host_hits:?}"
    );

    // Synthetic fixtures (including vmi-fixture-string) must pass cleanly
    let clean_hosts = concat!(
        "const url = 'https://fleet.example.invalid/';\n",
        "worker_id = 'worker-a'\n",
        "worker_id = 'vmi-fixture-string'\n",
    );
    assert!(
        scan_text_for_operator_hostnames("clean.mjs", clean_hosts).is_empty(),
        "synthetic hostnames and URLs must pass cleanly"
    );

    // Allowed ranges: RFC 5737, RFC 1918, loopback, RFC 6598 placeholder
    let clean = concat!(
        "a = \"192.0.2.10\"\n",
        "b = \"198.51.100.20\"\n",
        "c = \"203.0.113.30\"\n",
        "d = \"10.0.1.10\"\n",
        "e = \"192.168.1.100\"\n",
        "f = \"127.0.0.1\"\n",
        "g = \"100.64.0.10\"\n",
        "key = \"~/.ssh/id_ed25519\"\n",
    );
    let clean_hits = scan_text_for_violations("clean.toml", clean, true);
    assert!(
        clean_hits.is_empty(),
        "allowed RFC ranges must pass cleanly, got: {clean_hits:?}"
    );
}
