//! Conservative source admission for the bounded native compiler profile.
//!
//! These functions do not discover dependencies or authorize a cache hit. A
//! live caller must still capture complete include trees, revalidate positive
//! and negative facts, and independently prove the original compiler result.

use super::NativeCompileRefusal;

fn error(detail: impl std::fmt::Debug) -> NativeCompileRefusal {
    NativeCompileRefusal::Facts(format!("source admission: {detail:?}"))
}

/// Reject tokens with unobserved filesystem, clock, or compiler-extension inputs.
///
/// Set `attribute_tokens` for source and macro operands, including command-line
/// definitions. Other argv/environment strings still receive the basic token
/// check, but names such as the selected `clang` program are not code. False
/// refusals leave the original invocation available for stock execution.
///
/// # Errors
/// Returns a refusal for escaped/constructed tokens or unsupported extensions.
pub fn reject_indirect_tokens(
    bytes: &[u8],
    attribute_tokens: bool,
) -> Result<(), NativeCompileRefusal> {
    if !bytes.is_ascii()
        || bytes.contains(&b'\\')
        || bytes.contains(&0)
        || bytes
            .windows(2)
            .any(|pair| matches!(pair, b"??" | b"%:" | b"##" | b"R\"" | b"[["))
    {
        return Err(error(
            "source needs unsupported escaped or constructed tokens",
        ));
    }
    let raw = std::str::from_utf8(bytes).map_err(error)?;
    if raw.split(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_').any(|token| {
        matches!(token,
            "__TIMESTAMP__" | "__has_include" | "__has_include_next" | "__has_embed"
            | "_Pragma" | "__pragma" | "asm" | "__asm" | "__asm__"
            | "__attribute" | "__attribute__" | "__declspec" | "import" | "module")
            // Macro expansion can assemble attribute brackets without token
            // pasting. Reject extension identifiers and underscore aliases;
            // ordinary array indexing remains available.
            || (attribute_tokens && matches!(token.trim_matches('_'), "gnu" | "clang" | "msvc" | "intel"
                | "target" | "target_clones" | "target_version" | "cpu_dispatch" | "cpu_specific"))
    }) {
        return Err(error("source uses unclosed time, lookup, assembly or extension syntax"));
    }
    Ok(())
}

/// Validate one source/header and return every literal relative include name.
///
/// Includes in inactive preprocessor branches are deliberately returned too.
/// This is a conservative syntax profile, not a replacement preprocessor. The
/// caller must scan every potentially selected retained header recursively and
/// key complete directory trees, including search misses and empty roots.
///
/// # Errors
/// Refuses dynamic or escaping includes, unsupported directives, ambiguous
/// token construction, and syntax capable of unobserved reads or time inputs.
pub fn literal_includes(bytes: &[u8]) -> Result<Vec<String>, NativeCompileRefusal> {
    reject_indirect_tokens(bytes, true)?;
    if bytes.iter().enumerate().any(|(index, byte)| {
        (*byte < 32 && !matches!(*byte, b'\t' | b'\n' | b'\r'))
            || (*byte == b'\r' && bytes.get(index + 1) != Some(&b'\n'))
            || *byte == 127
    }) {
        return Err(error(
            "source contains unsupported preprocessing control characters",
        ));
    }
    // Preserve newlines while replacing comments. Quotes are tracked so an
    // apparent comment inside a string cannot conceal a real later directive.
    let mut clean = bytes.to_vec();
    let mut index = 0;
    let mut quote = None;
    while index < clean.len() {
        if let Some(delimiter) = quote {
            if clean[index] == delimiter {
                quote = None;
            }
            if clean[index] == b'\n' || clean[index] == b'\r' {
                return Err(error("multiline literals are outside the compiler profile"));
            }
            index += 1;
        } else if matches!(clean[index], b'\'' | b'"') {
            quote = Some(clean[index]);
            index += 1;
        } else if clean[index..].starts_with(b"//") {
            while index < clean.len() && clean[index] != b'\n' {
                clean[index] = b' ';
                index += 1;
            }
        } else if clean[index..].starts_with(b"/*") {
            clean[index..index + 2].fill(b' ');
            index += 2;
            let mut ended = false;
            while index < clean.len() {
                if clean[index..].starts_with(b"*/") {
                    clean[index..index + 2].fill(b' ');
                    index += 2;
                    ended = true;
                    break;
                }
                if clean[index] != b'\n' {
                    clean[index] = b' ';
                }
                index += 1;
            }
            if !ended {
                return Err(error("unterminated source comment"));
            }
        } else {
            index += 1;
        }
    }
    if quote.is_some() {
        return Err(error("unterminated source literal"));
    }
    let text = std::str::from_utf8(&clean).map_err(error)?;
    let mut includes = Vec::new();
    for line in text.lines() {
        let line = line.trim_start();
        let Some(directive) = line.strip_prefix('#') else {
            continue;
        };
        let directive = directive.trim_start();
        let end = directive
            .find(|ch: char| !ch.is_ascii_alphabetic() && ch != '_')
            .unwrap_or(directive.len());
        let (name, rest) = directive.split_at(end);
        let rest = rest.trim();
        if rest.contains('#') {
            return Err(error("constructed preprocessor tokens are not admitted"));
        }
        match name {
            // The live profile refuses symlinks, hardlinks and path aliases,
            // so Clang's file-identity guard has a single captured meaning.
            "pragma" if rest == "once" => {}
            "include" => {
                let header = if let Some(header) = rest.strip_prefix('"') {
                    header.strip_suffix('"')
                } else if let Some(header) = rest.strip_prefix('<') {
                    header.strip_suffix('>')
                } else {
                    None
                }
                .ok_or_else(|| error("only literal include names are admitted"))?;
                if header.is_empty()
                    || header
                        .split('/')
                        .any(|part| part.is_empty() || matches!(part, "." | ".."))
                    || header
                        .bytes()
                        .any(|byte| byte <= 32 || matches!(byte, b'"' | b'<' | b'>' | b'\''))
                {
                    return Err(error(
                        "include operand is not a bounded relative header name",
                    ));
                }
                includes.push(header.to_owned());
            }
            "" | "define" | "undef" | "if" | "ifdef" | "ifndef" | "elif" | "else" | "endif"
            | "error" | "warning" => {}
            _ => {
                return Err(error(
                    "preprocessor directive is outside the compiler profile",
                ));
            }
        }
    }
    Ok(includes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_headers_arrays_comments_and_line_endings_remain_ordinary_source() {
        assert_eq!(
            literal_includes(b"#include \"nested/value.h\"\nint answer(void) { return VALUE; }\n")
                .unwrap(),
            vec!["nested/value.h"]
        );
        assert_eq!(
            literal_includes(b"const char *s=\"/*\";\n/* comment */ #include \"x.h\"\n").unwrap(),
            vec!["x.h"]
        );
        assert_eq!(
            literal_includes(b"#include <a.h>\r\n#if 0\r\n#include \"b.h\"\r\n#endif\r\n").unwrap(),
            vec!["a.h", "b.h"]
        );
        assert!(
            literal_includes(b"int values[2] = {1,2}; int value(int i) { return values[i]; }\n")
                .is_ok()
        );
    }

    #[test]
    fn source_profile_closes_indirect_reads_and_time_observation() {
        for source in [
            "#include HEADER\n",
            "#include \"../escape.h\"\n",
            "#include \"/etc/passwd\"\n",
            "#include_next <x.h>\n",
            "#pragma GCC dependency \"secret\"\n",
            "#pragma once extra\n",
            "#pragma ONCE\n",
            "#embed \"secret\"\n",
            "#import <x.h>\n",
            "const char *x=__TIMESTAMP__;",
            "#define JOIN(a,b) a ## b\n",
            "#if __has_include(\"x.h\")\n#endif\n",
            "_Pragma(\"GCC dependency secret\")",
            "asm(\".incbin secret\");",
            "__asm__(\".include secret\");",
            "__attribute__((target(\"arch=native\"))) int x;",
            "[[gnu::target(\"arch=native\")]] int native(void);",
            "#define L [\nL L gnu::target(\"arch=native\")]] int native(void);",
            "#define ID(x) x\nID([) ID([) __gnu__::__target__(\"arch=native\")]] int native(void);",
            "#inc\\\nlude \"secret\"\n",
            "%:include <secret>\n",
            "??=include <secret>\n",
            "auto x=R\"(raw)\";",
            "import secret;",
            "#include <x.h>\rint x;",
            "\u{b}#include <x.h>",
        ] {
            assert!(
                literal_includes(source.as_bytes()).is_err(),
                "admitted {source}"
            );
        }
    }

    #[test]
    fn macro_aliases_cannot_construct_attributes_but_compiler_paths_are_not_code() {
        assert!(reject_indirect_tokens(b"/__rabs/toolchain/bin/clang", false).is_ok());
        for definition in [
            "V=gnu",
            "V=__gnu__",
            "A=__target__",
            "A=cpu_specific",
            "X=asm",
            "T=__TIMESTAMP__",
            "JOIN(a,b)=a##b",
            "L=\\u005b",
        ] {
            assert!(
                reject_indirect_tokens(definition.as_bytes(), true).is_err(),
                "admitted {definition}"
            );
        }
        assert!(reject_indirect_tokens(b"ANSWER=42", true).is_ok());
    }

    #[test]
    fn only_literal_pragma_once_is_supported() {
        for source in [
            "#pragma once\n#include \"value.h\"\n",
            "# pragma /* retained file identity */ once // end\n#include <value.h>\n",
        ] {
            assert_eq!(
                literal_includes(source.as_bytes()).unwrap(),
                vec!["value.h"]
            );
        }
        for source in [
            "#pragma GCC target(\"arch=native\")\n",
            "#pragma pack(1)\n",
            "#pragma once extra\n",
            "#pragma ONCE\n",
        ] {
            assert!(literal_includes(source.as_bytes()).is_err());
        }
    }
}
