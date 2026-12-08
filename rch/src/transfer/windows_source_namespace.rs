//! Refuse source names that a Windows upload cannot preserve.
//!
//! Validate the complete rsync selection, including implied parents, before
//! comparing receiver bytes or creating an archive. ASCII case aliases,
//! Win32 device names, trailing-dot/space aliases and non-directory parents
//! must not silently select different source bytes on the worker. Unicode
//! names remain unchanged; this does not emulate every filesystem's Unicode
//! collation, existing 8.3 aliases or receiver reparse points.

use anyhow::{Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// Rsync's C-locale listing quotes unsafe filename bytes as `\#ooo`, including
/// a backslash that precedes an escape-looking literal. Decode exactly once:
/// a selected literal `\#012` must not turn into a newline or another name.
pub(super) fn decode_rsync_name(name: &str) -> Result<String> {
    let input = name.as_bytes();
    let mut output = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index..].starts_with(b"\\#")
            && input.len() - index >= 5
            && matches!(input[index + 2], b'0'..=b'3')
            && input[index + 3..index + 5]
                .iter()
                .all(|byte| matches!(byte, b'0'..=b'7'))
        {
            output.push(
                (input[index + 2] - b'0') * 64
                    + (input[index + 3] - b'0') * 8
                    + (input[index + 4] - b'0'),
            );
            index += 5;
        } else {
            output.push(input[index]);
            index += 1;
        }
    }
    String::from_utf8(output)
        .context("selected Windows source path is not UTF-8 after rsync decoding")
}

fn valid_component(component: &str) -> bool {
    if component.is_empty()
        || matches!(component, "." | "..")
        || component.ends_with(['.', ' '])
        || component.chars().any(|ch| {
            ch.is_control() || matches!(ch, '<' | '>' | ':' | '"' | '\\' | '|' | '?' | '*')
        })
    {
        return false;
    }
    // Device names remain reserved with an extension and at nested depths.
    // Win32 also recognizes superscript 1, 2 and 3 in COM/LPT names.
    // https://learn.microsoft.com/windows/win32/fileio/naming-a-file
    let stem = component.split('.').next().unwrap_or(component);
    let stem = stem.trim_end_matches(' ').to_ascii_lowercase();
    if matches!(stem.as_str(), "con" | "prn" | "aux" | "nul") {
        return false;
    }
    !stem
        .strip_prefix("com")
        .or_else(|| stem.strip_prefix("lpt"))
        .is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}

/// `paths` contains files and links; neither may be another selected member's
/// parent. Rsync appends one slash to directory records. Accept that transport
/// marker without normalizing any filename or altering the caller's selection.
pub(super) fn validate(paths: &[PathBuf], directories: &[PathBuf]) -> Result<()> {
    let mut explicit = BTreeSet::new();
    let mut namespace = BTreeMap::<String, (String, bool)>::new();
    for (path, directory) in paths
        .iter()
        .map(|path| (path, false))
        .chain(directories.iter().map(|path| (path, true)))
    {
        let raw = path
            .to_str()
            .context("selected Windows source path is not UTF-8")?;
        let path = if directory {
            raw.strip_suffix('/').unwrap_or(raw)
        } else {
            raw
        };
        anyhow::ensure!(
            explicit.insert(path),
            "duplicate Windows source member: {path:?}"
        );
        let mut components = path.split('/').peekable();
        let mut prefix = String::new();
        while let Some(component) = components.next() {
            anyhow::ensure!(
                valid_component(component),
                "source filename cannot be represented on a Windows worker: {path:?}"
            );
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(component);
            let is_directory = components.peek().is_some() || directory;
            let key = prefix.to_ascii_lowercase();
            if let Some((original, previous_directory)) = namespace.get(&key) {
                anyhow::ensure!(
                    original == &prefix && *previous_directory == is_directory,
                    "selected source namespace aliases or conflicts on Windows: {original:?} and {prefix:?}"
                );
            } else {
                namespace.insert(key, (prefix.clone(), is_directory));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(paths: &[&str]) -> Vec<PathBuf> {
        paths.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn rsync_listing_decodes_utf8_and_escape_looking_literals_exactly_once() {
        for (listing, name) in [
            (r"src/\#351\#233\#252.rs", "src/雪.rs"),
            (r"devices/COM\#302\#271.txt", "devices/COM¹.txt"),
            (r"src/\#134#012.rs", r"src/\#012.rs"),
            (r"src/\#134#134#012.rs", r"src/\#134#012.rs"),
            ("src/name with spaces.rs", "src/name with spaces.rs"),
            ("src/雪.rs", "src/雪.rs"),
        ] {
            assert_eq!(decode_rsync_name(listing).unwrap(), name);
        }
        let device = decode_rsync_name(r"devices/COM\#302\#271.txt").unwrap();
        assert!(validate(&names(&[&device]), &[]).is_err());
        let control = decode_rsync_name(r"src/name\#012.rs").unwrap();
        assert!(validate(&names(&[&control]), &[]).is_err());
        assert!(decode_rsync_name(r"src/\#377.rs").is_err());
    }

    #[test]
    fn valid_names_and_directory_transport_markers_remain_unchanged() {
        let mut paths = names(&[
            "src/name with spaces.rs",
            "src/literal[1].rs",
            "src/雪.rs",
            "src/-C",
            "scratch/generated.rs",
            "data/input.bin",
            "artifacts/fixture.txt",
            ".cargo/config.toml",
            ".claude/settings.json",
            "fixtures/.ntm",
            "fixtures/.beads-recovery",
            ".ntm-fixtures/input",
            "devices/COM0.rs",
            "devices/COM10.rs",
            "devices/nulled.txt",
            "devices/LPT12.rs",
        ]);
        let mut directories = names(&["src/", "empty/", "fixtures", "devices/"]);
        let original = (paths.clone(), directories.clone());
        validate(&paths, &directories).unwrap();
        assert_eq!((paths.clone(), directories.clone()), original);
        paths.reverse();
        directories.reverse();
        validate(&paths, &directories).unwrap();
        validate(&[], &[]).unwrap();
        validate(&names(&[".ntm/session.json"]), &names(&[".ntm/"])).unwrap();
    }

    #[test]
    fn reserved_devices_are_refused_in_files_directories_and_implied_parents() {
        for device in [
            "CON", "prn", "Aux", "NUL", "COM1", "COM9", "LPT1", "LPT9", "COM¹", "COM²", "COM³",
            "LPT¹", "LPT²", "LPT³",
        ] {
            for prefix in ["", "nested/deep/"] {
                for suffix in ["", ".txt", ".tar.gz", " .txt"] {
                    let name = format!("{prefix}{device}{suffix}");
                    assert!(validate(&names(&[&name]), &[]).is_err(), "file {name:?}");
                    assert!(
                        validate(&[], &names(&[&format!("{name}/")])).is_err(),
                        "directory {name:?}"
                    );
                    assert!(
                        validate(&names(&[&format!("{name}/child")]), &[]).is_err(),
                        "parent {name:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn invalid_components_are_refused_without_normalization() {
        for path in [
            "",
            "/absolute",
            "../outside",
            "a/../b",
            "a/./b",
            "a//b",
            "a/",
            "src/name.",
            "src/name ",
            "src/parent./child",
            "src/parent /child",
            r"src/a\b",
            "src/a:stream",
            "src/a<b",
            "src/a>b",
            "src/a\"b",
            "src/a|b",
            "src/a?b",
            "src/a*b",
            "src/a\nb",
            "src/a\0b",
        ] {
            assert!(validate(&names(&[path]), &[]).is_err(), "{path:?}");
        }
        for path in ["", "/", "a//", "a/./", "a/../", "a./", "a /", "a//b/"] {
            assert!(
                validate(&[], &names(&[path])).is_err(),
                "directory {path:?}"
            );
        }
    }

    #[test]
    fn case_aliases_include_implied_and_explicit_parents() {
        for (left, right) in [
            ("src/Lib.rs", "src/lib.rs"),
            ("Src/one.rs", "src/two.rs"),
            ("src/deep/one", "src/Deep/two"),
        ] {
            let mut paths = names(&[left, right]);
            assert!(validate(&paths, &[]).is_err(), "{left} versus {right}");
            paths.reverse();
            assert!(
                validate(&paths, &[]).is_err(),
                "reverse {left} versus {right}"
            );
        }
        assert!(validate(&names(&["src/file"]), &names(&["Src/"])).is_err());
        assert!(validate(&[], &names(&["empty/", "Empty/"])).is_err());
    }

    #[test]
    fn non_directories_cannot_be_parents_and_duplicate_members_are_refused() {
        for paths in [["parent", "parent/child"], ["parent/child", "parent"]] {
            assert!(validate(&names(&paths), &[]).is_err());
        }
        assert!(validate(&names(&["parent"]), &names(&["parent/child/"])).is_err());
        assert!(validate(&names(&["same", "same"]), &[]).is_err());
        assert!(validate(&[], &names(&["same", "same/"])).is_err());
        assert!(validate(&names(&["same"]), &names(&["same/"])).is_err());
        validate(&names(&["parent/child"]), &names(&["parent/"])).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_names_are_refused_before_archive_construction() {
        use std::os::unix::ffi::OsStringExt;

        let path = PathBuf::from(std::ffi::OsString::from_vec(
            b"src/invalid-\xff.rs".to_vec(),
        ));
        assert!(validate(std::slice::from_ref(&path), &[]).is_err());
        assert!(validate(&[], &[path]).is_err());
    }
}
