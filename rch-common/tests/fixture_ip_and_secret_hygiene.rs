//! Security hygiene guard for tracked fixtures, examples, and docs (`bd-n1h4k`).
//!
//! Ensures public repository fixtures never leak real production worker IPs,
//! real Tailscale host addresses outside the RFC 6598 placeholder block
//! (`100.64.0.0/24`), or private operator SSH key filenames.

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

/// Extract dotted-quad IPv4 tokens bounded by non-alphanumeric / non-dot chars
/// (skipping 4-part version strings prefixed with `v` or preceded by a dot).
fn scan_text_for_violations(label: &str, text: &str) -> Vec<String> {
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

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if matches!(
            name.to_str(),
            Some("target" | "node_modules" | ".git" | "dist")
        ) {
            continue;
        }
        if path.is_dir() {
            collect_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

#[test]
fn fixture_ip_and_secret_hygiene_test() {
    let root = workspace_root();
    let mut files = Vec::new();
    for rel in ["tests", "dashboard/tests", "examples", "docs"] {
        collect_files(&root.join(rel), &mut files);
    }
    files.sort();
    assert!(
        !files.is_empty(),
        "hygiene guard must scan real workspace fixture/doc directories"
    );

    let mut findings = Vec::new();
    for path in files {
        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .display()
            .to_string();
        findings.extend(scan_text_for_violations(&rel, &content));
    }

    assert!(
        findings.is_empty(),
        "Found leaked non-documentation IPv4 literals or operator SSH key markers:\n{}",
        findings.join("\n")
    );
}

#[test]
fn fixture_hygiene_scanner_rejects_planted_leaks_and_allows_rfc_ranges() {
    // Planted negatives: public IPv4, live Tailscale IP, operator PEM filenames
    let planted = concat!(
        "host = \"209.145.54.164\"\n",
        "api = \"http://100.90.148.85:9101\"\n",
        "identity_file = \"~/.ssh/contabo_new_baremetal_box.pem\"\n",
        "identity_file = \"~/.ssh/je_ovh_ssh_key.pem\"\n",
    );
    let hits = scan_text_for_violations("planted.toml", planted);
    assert_eq!(
        hits.len(),
        5,
        "expected 2 IP hits + 3 key marker hits, got: {hits:?}"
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
    let clean_hits = scan_text_for_violations("clean.toml", clean);
    assert!(
        clean_hits.is_empty(),
        "allowed RFC ranges must pass cleanly, got: {clean_hits:?}"
    );
}
