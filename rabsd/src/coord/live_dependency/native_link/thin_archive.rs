//! Bounded GNU thin-archive member discovery, without consulting an archiver
//! or plugin. Only direct external files are admitted; nested archive offsets
//! require a separate closure model.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

pub(crate) const MAGIC: &[u8] = b"!<thin>\n";
const HEADER_BYTES: usize = 60;
const MAX_METADATA_BYTES: usize = 16 * 1024 * 1024;
const MAX_MEMBERS: usize = 4096;
const MAX_SYMBOLS: usize = 262_144;
const MAX_NAME_BYTES: usize = 4096;

fn failure(detail: impl std::fmt::Display) -> String {
    format!("thin archive: {detail}")
}

fn decimal(bytes: &[u8]) -> Result<usize, String> {
    let text = std::str::from_utf8(bytes)
        .map_err(failure)?
        .trim_end_matches(' ');
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(failure("invalid decimal header field"));
    }
    text.parse().map_err(failure)
}

fn member_name(bytes: &[u8]) -> Result<&str, String> {
    if bytes.is_empty()
        || bytes.len() > MAX_NAME_BYTES
        || bytes
            .iter()
            .any(|byte| byte.is_ascii_control() || *byte == b'\\')
    {
        return Err(failure("invalid external member name"));
    }
    let name = std::str::from_utf8(bytes).map_err(failure)?;
    if Path::new(name).is_absolute() {
        return Err(failure("absolute external member path is not relocatable"));
    }
    if Path::new(name).components().count() > 128 {
        return Err(failure("external member path exceeds component bound"));
    }
    Ok(name)
}

fn name_table(bytes: &[u8]) -> Result<BTreeMap<usize, &str>, String> {
    let mut names = BTreeMap::new();
    let mut offset = 0;
    while offset < bytes.len() {
        // GNU ar includes a final newline in the table's advertised size to
        // make it even. It is padding, not another filename.
        if bytes.get(offset..) == Some(b"\n") {
            break;
        }
        let tail = &bytes[offset..];
        let end = tail
            .windows(2)
            .position(|pair| pair == b"/\n")
            .ok_or_else(|| failure("unterminated GNU filename table entry"))?;
        if names.len() >= MAX_MEMBERS {
            return Err(failure("filename table exceeds member bound"));
        }
        names.insert(offset, member_name(&tail[..end])?);
        offset += end + 2;
    }
    Ok(names)
}

fn symbol_offsets(bytes: &[u8], width: usize) -> Result<Vec<usize>, String> {
    let integer = |bytes: &[u8]| -> Result<usize, String> {
        let value = match width {
            4 => u64::from(u32::from_be_bytes(bytes.try_into().map_err(failure)?)),
            8 => u64::from_be_bytes(bytes.try_into().map_err(failure)?),
            _ => return Err(failure("unsupported symbol index width")),
        };
        usize::try_from(value).map_err(failure)
    };
    let count = integer(
        bytes
            .get(..width)
            .ok_or_else(|| failure("truncated symbol index count"))?,
    )?;
    if count > MAX_SYMBOLS {
        return Err(failure("symbol index count exceeds bound"));
    }
    let end = count
        .checked_add(1)
        .and_then(|count| count.checked_mul(width))
        .ok_or_else(|| failure("symbol index size overflows"))?;
    let offsets = bytes
        .get(width..end)
        .ok_or_else(|| failure("truncated symbol index offsets"))?;
    offsets.chunks_exact(width).map(integer).collect()
}

/// Enumerate every direct external member, retaining order and duplicates.
/// Thin members have headers but no embedded payload: only the symbol and
/// filename tables advance by their advertised data size.
pub(crate) fn members(bytes: &[u8]) -> Result<Vec<String>, String> {
    if !bytes.starts_with(MAGIC) || bytes.len() > MAX_METADATA_BYTES {
        return Err(failure("unsupported magic or metadata size"));
    }
    let mut offset = MAGIC.len();
    let mut names = None;
    let mut symbol_table = false;
    let mut indexed_headers = Vec::new();
    let mut member_headers = BTreeSet::new();
    let mut external_members = false;
    let mut members = Vec::new();
    while offset < bytes.len() {
        let header_offset = offset;
        let header = bytes
            .get(offset..offset + HEADER_BYTES)
            .ok_or_else(|| failure("truncated member header"))?;
        if &header[58..] != b"`\n" {
            return Err(failure("invalid member header terminator"));
        }
        let size = decimal(&header[48..58])?;
        let raw_name = std::str::from_utf8(&header[..16])
            .map_err(failure)?
            .trim_end_matches(' ');
        offset += HEADER_BYTES;
        if matches!(raw_name, "/" | "/SYM64/" | "//") {
            if external_members {
                return Err(failure("special table follows external members"));
            }
            let end = offset
                .checked_add(size)
                .ok_or_else(|| failure("table size overflows"))?;
            let data = bytes
                .get(offset..end)
                .ok_or_else(|| failure("truncated table data"))?;
            if raw_name == "//" {
                if names.is_some() {
                    return Err(failure("duplicate filename table"));
                }
                names = Some(name_table(data)?);
            } else {
                if symbol_table || names.is_some() {
                    return Err(failure("unsupported symbol table ordering"));
                }
                symbol_table = true;
                indexed_headers = symbol_offsets(data, if raw_name == "/" { 4 } else { 8 })?;
            }
            offset = end;
            if size % 2 != 0 {
                if bytes.get(offset) != Some(&b'\n') {
                    return Err(failure("missing table alignment padding"));
                }
                offset += 1;
            }
            continue;
        }
        external_members = true;
        if members.len() >= MAX_MEMBERS {
            return Err(failure("external member count exceeds bound"));
        }
        let name = if let Some(reference) = raw_name.strip_prefix('/') {
            if reference.contains(':') {
                return Err(failure("nested archive member offsets are not captured"));
            }
            let index = decimal(reference.as_bytes())?;
            names
                .as_ref()
                .and_then(|table| table.get(&index))
                .copied()
                .ok_or_else(|| failure("filename reference is not an entry boundary"))?
        } else {
            if raw_name.starts_with("#1/") {
                return Err(failure("BSD extended thin member names are unsupported"));
            }
            let inline = raw_name.strip_suffix('/').unwrap_or(raw_name);
            if inline.contains('/') {
                return Err(failure(
                    "inline member names must use the GNU filename table",
                ));
            }
            member_name(inline.as_bytes())?
        };
        members.push(name.to_owned());
        member_headers.insert(header_offset);
    }
    // BFD follows symbol-index offsets directly, rather than first requiring
    // a sequential archive member. An offset into a table could otherwise
    // open an external file hidden from the enumeration above.
    if indexed_headers
        .iter()
        .any(|offset| !member_headers.contains(offset))
    {
        return Err(failure(
            "symbol index references an uncaptured member header",
        ));
    }
    Ok(members)
}

/// Resolve a member relative to the archive's directory without crossing its
/// retained virtual root. GNU ar routinely emits `../objects/member.o` here.
pub(crate) fn member_path(archive: &Path, root: &Path, name: &str) -> Result<PathBuf, String> {
    member_name(name.as_bytes())?;
    let relative = archive
        .strip_prefix(root)
        .map_err(|_| failure("archive leaves retained root"))?;
    let mut relative = relative
        .parent()
        .ok_or_else(|| failure("archive has no directory"))?
        .to_path_buf();
    for component in Path::new(name).components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir if relative.pop() => {}
            Component::Normal(part) => relative.push(part),
            _ => return Err(failure("external member escapes retained root")),
        }
    }
    Ok(root.join(relative))
}

/// Check the original lookup route before normalizing `..`. A symlinked
/// archive can select different external files from the same archive bytes.
/// Callers retain this route and recheck it before accepting a result.
pub(crate) fn ordinary_path(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() {
        return Err(failure("input lookup route must be absolute"));
    }
    let mut checked = PathBuf::new();
    for component in path.components() {
        checked.push(component.as_os_str());
        let metadata = std::fs::symlink_metadata(&checked).map_err(failure)?;
        if metadata.file_type().is_symlink() {
            return Err(failure("input lookup route contains a symlink"));
        }
    }
    let metadata = std::fs::symlink_metadata(&checked).map_err(failure)?;
    if !metadata.is_file() {
        return Err(failure("external input is not an ordinary file"));
    }
    std::fs::canonicalize(checked).map_err(failure)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(archive: &mut Vec<u8>, name: &str, size: usize) {
        assert!(name.len() <= 16);
        archive.extend_from_slice(
            format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 644).as_bytes(),
        );
    }

    fn table(archive: &mut Vec<u8>, name: &str, bytes: &[u8]) {
        header(archive, name, bytes.len());
        archive.extend_from_slice(bytes);
        if !bytes.len().is_multiple_of(2) {
            archive.push(b'\n');
        }
    }

    #[test]
    fn direct_members_do_not_consume_advertised_payloads() {
        for symbol in ["/", "/SYM64/"] {
            let mut archive = MAGIC.to_vec();
            table(&mut archive, symbol, &[0; 8]);
            table(&mut archive, "//", b"../objects/long name.o/\nother.o/\n\n");
            header(&mut archive, "/0", 4096);
            header(&mut archive, "short.o/", 128);
            header(&mut archive, "/24", 8192);
            header(&mut archive, "/0", 4096);
            assert_eq!(
                members(&archive).unwrap(),
                [
                    "../objects/long name.o",
                    "short.o",
                    "other.o",
                    "../objects/long name.o"
                ]
            );
        }
        assert!(members(MAGIC).unwrap().is_empty());
    }

    #[test]
    fn malformed_and_nested_references_are_refused() {
        let mut valid = MAGIC.to_vec();
        table(&mut valid, "//", b"member.o/\n");
        for name in ["/0:82", "/1", "/999", "/x", "#1/8", "/UNKNOWN/"] {
            let mut archive = valid.clone();
            header(&mut archive, name, 10);
            assert!(members(&archive).is_err(), "{name}");
        }
        for bytes in [b"/absolute.o/\n".as_slice(), b"bad\0.o/\n", b"unterminated"] {
            let mut archive = MAGIC.to_vec();
            table(&mut archive, "//", bytes);
            assert!(members(&archive).is_err());
        }
        let mut duplicate = valid.clone();
        table(&mut duplicate, "//", b"second.o/\n");
        assert!(members(&duplicate).is_err());
        let mut misplaced = valid.clone();
        header(&mut misplaced, "/0", 10);
        table(&mut misplaced, "/", &[0; 4]);
        assert!(members(&misplaced).is_err());
        header(&mut valid, "/0", 10);
        for end in [0, 7, valid.len() - 1] {
            assert!(members(&valid[..end]).is_err());
        }
        *valid.last_mut().unwrap() = b'x';
        assert!(members(&valid).is_err());
    }

    #[test]
    fn symbol_indexes_only_reference_enumerated_member_headers() {
        for (kind, width) in [("/", 4_usize), ("/SYM64/", 8)] {
            let mut archive = MAGIC.to_vec();
            let mut index = Vec::new();
            let member_offset = MAGIC.len() + HEADER_BYTES + width * 2 + 2;
            if width == 4 {
                index.extend_from_slice(&1_u32.to_be_bytes());
                index.extend_from_slice(&(member_offset as u32).to_be_bytes());
            } else {
                index.extend_from_slice(&1_u64.to_be_bytes());
                index.extend_from_slice(&(member_offset as u64).to_be_bytes());
            }
            index.extend_from_slice(b"x\0");
            table(&mut archive, kind, &index);
            header(&mut archive, "member.o/", 100);
            assert_eq!(members(&archive).unwrap(), ["member.o"]);

            // A fabricated header inside index data must not acquire input
            // authority, even though GNU BFD follows armap offsets directly.
            let mut hidden = MAGIC.to_vec();
            let hidden_offset = MAGIC.len() + HEADER_BYTES + index.len();
            if width == 4 {
                index[width..width * 2].copy_from_slice(&(hidden_offset as u32).to_be_bytes());
            } else {
                index[width..width * 2].copy_from_slice(&(hidden_offset as u64).to_be_bytes());
            }
            header(&mut index, "hidden.o/", 100);
            table(&mut hidden, kind, &index);
            assert!(members(&hidden).unwrap_err().contains("uncaptured"));

            let mut truncated = MAGIC.to_vec();
            table(&mut truncated, kind, &index[..width]);
            assert!(members(&truncated).is_err());
        }
    }

    #[test]
    fn member_limits_and_root_escape_are_refused() {
        let mut archive = MAGIC.to_vec();
        for _ in 0..=MAX_MEMBERS {
            header(&mut archive, "a.o/", 1);
        }
        assert!(members(&archive).unwrap_err().contains("bound"));
        let root = Path::new("/__rabs/workspace");
        let archive = root.join("build/libthin.a");
        assert_eq!(
            member_path(&archive, root, "../objects/long name.o").unwrap(),
            root.join("objects/long name.o")
        );
        for name in [
            "../../outside.o",
            "/tmp/outside.o",
            "../a/../../../outside.o",
            "a\\b.o",
        ] {
            assert!(member_path(&archive, root, name).is_err(), "{name}");
        }
    }

    #[cfg(target_os = "linux")]
    fn fixture() -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "rabs-thin-inputs-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        path
    }

    #[cfg(target_os = "linux")]
    fn run(cwd: &Path, tool: &str, args: &[&str]) {
        let output = std::process::Command::new(tool)
            .args(args)
            .current_dir(cwd)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{tool}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn real_gnu_archive_members_follow_external_object_mutations() {
        let root = fixture();
        std::fs::create_dir(root.join("objects")).unwrap();
        std::fs::create_dir(root.join("libraries")).unwrap();
        let source = root.join("objects/long member.c");
        std::fs::write(&source, "int library_value(void) { return 7; }\n").unwrap();
        run(
            &root,
            "/usr/bin/cc",
            &[
                "-O0",
                "-g0",
                "-c",
                "objects/long member.c",
                "-o",
                "objects/long member.o",
            ],
        );
        run(
            &root,
            "/usr/bin/ar",
            &["crsDT", "libraries/libthin.a", "objects/long member.o"],
        );
        let archive_path = root.join("libraries/libthin.a");
        let archive = std::fs::read(&archive_path).unwrap();
        let members = members(&archive).unwrap();
        assert_eq!(members, ["../objects/long member.o"]);
        let member = member_path(&archive_path, &root, &members[0]).unwrap();
        let route = archive_path.parent().unwrap().join(&members[0]);
        assert_eq!(ordinary_path(&route).unwrap(), member);
        let before_member = std::fs::read(&member).unwrap();
        run(
            &root,
            "/usr/bin/ld",
            &[
                "-r",
                "--whole-archive",
                "libraries/libthin.a",
                "-o",
                "before.o",
            ],
        );
        std::fs::write(&source, "int library_value(void) { return 11; }\n").unwrap();
        run(
            &root,
            "/usr/bin/cc",
            &[
                "-O0",
                "-g0",
                "-c",
                "objects/long member.c",
                "-o",
                "objects/long member.o",
            ],
        );
        run(
            &root,
            "/usr/bin/ld",
            &[
                "-r",
                "--whole-archive",
                "libraries/libthin.a",
                "-o",
                "after.o",
            ],
        );
        assert_eq!(archive, std::fs::read(&archive_path).unwrap());
        assert_ne!(before_member, std::fs::read(&member).unwrap());
        assert_ne!(
            std::fs::read(root.join("before.o")).unwrap(),
            std::fs::read(root.join("after.o")).unwrap()
        );
        run(
            &root,
            "/usr/bin/ar",
            &["crsD", "libraries/regular.a", "objects/long member.o"],
        );
        run(
            &root,
            "/usr/bin/ar",
            &["crsDT", "libraries/nested.a", "libraries/regular.a"],
        );
        assert!(
            super::members(&std::fs::read(root.join("libraries/nested.a")).unwrap())
                .unwrap_err()
                .contains("nested")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lookup_routes_refuse_archive_and_member_symlinks() {
        use std::os::unix::fs::symlink;
        let root = fixture();
        std::fs::create_dir(root.join("objects")).unwrap();
        std::fs::create_dir(root.join("libraries")).unwrap();
        std::fs::write(root.join("objects/member.o"), b"member").unwrap();
        std::fs::write(root.join("libraries/libthin.a"), MAGIC).unwrap();
        symlink("libraries/libthin.a", root.join("alias.a")).unwrap();
        symlink("objects", root.join("alias_objects")).unwrap();
        for route in [
            "alias.a",
            "alias_objects/member.o",
            "alias_objects/../libraries/libthin.a",
        ] {
            assert!(ordinary_path(&root.join(route)).is_err(), "{route}");
        }
        assert_eq!(
            ordinary_path(&root.join("libraries/../objects/member.o")).unwrap(),
            root.join("objects/member.o")
        );
    }
}
