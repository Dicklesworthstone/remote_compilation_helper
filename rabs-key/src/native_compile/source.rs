//! Conservative source admission for the bounded native compiler profile.
//!
//! These functions do not discover dependencies or authorize a cache hit. A
//! live caller must still capture complete include trees, revalidate positive
//! and negative facts, and independently prove the original compiler result.

use super::NativeCompileRefusal;

fn error(detail: impl std::fmt::Debug) -> NativeCompileRefusal {
    NativeCompileRefusal::Facts(format!("source admission: {detail:?}"))
}

fn attribute_spelling(name: &str) -> &str {
    name.strip_prefix("__")
        .and_then(|name| name.strip_suffix("__"))
        .unwrap_or(name)
}

fn attribute_macro_name(name: &str) -> bool {
    matches!(name, "__attribute" | "__attribute__")
        || matches!(
            attribute_spelling(name),
            "always_inline"
                | "artificial"
                | "cold"
                | "const"
                | "flatten"
                | "hot"
                | "leaf"
                | "malloc"
                | "may_alias"
                | "noinline"
                | "noreturn"
                | "nothrow"
                | "packed"
                | "pure"
                | "returns_nonnull"
                | "transparent_union"
                | "unused"
                | "used"
                | "warn_unused_result"
                | "weak"
                | "aligned"
                | "constructor"
                | "destructor"
                | "alloc_align"
                | "format_arg"
                | "vector_size"
                | "alloc_size"
                | "nonnull"
                | "visibility"
                | "format"
                | "deprecated"
                | "printf"
                | "scanf"
                | "strftime"
                | "strfmon"
                | "gnu_printf"
                | "gnu_scanf"
        )
}

/// A recognized literal attribute must survive preprocessing unchanged. Check
/// every retained header and command-line definition, not just the file that
/// uses it, so another input cannot redefine its name or an operand keyword.
pub(super) fn ordinary_macro_definition(definition: &str) -> bool {
    let name_end = definition
        .find(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .unwrap_or(definition.len());
    if name_end == 0
        || definition.as_bytes()[0].is_ascii_digit()
        || attribute_macro_name(&definition[..name_end])
    {
        return false;
    }
    let Some(parameters) = definition[name_end..].strip_prefix('(') else {
        return true;
    };
    let Some((parameters, _)) = parameters.split_once(')') else {
        return false;
    };
    !parameters
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .any(attribute_macro_name)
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

/// Analyze translation-phase line splicing without changing retained inputs.
/// Splicing precedes both comment recognition and identifier recognition: a
/// forbidden builtin or directive split across physical lines is still one
/// token, and a continued line comment still hides the following physical line.
fn logical_source(bytes: &[u8]) -> Result<Vec<u8>, NativeCompileRefusal> {
    if !bytes.is_ascii()
        || bytes.windows(2).any(|pair| pair == b"??")
        || bytes.iter().enumerate().any(|(index, byte)| {
            (*byte < 32 && !matches!(*byte, b'\t' | b'\n' | b'\r'))
                || (*byte == b'\r' && bytes.get(index + 1) != Some(&b'\n'))
                || *byte == 127
        })
    {
        return Err(error(
            "source contains unsupported encoding, trigraphs or preprocessing control characters",
        ));
    }
    let mut logical = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index..].starts_with(b"\\\n") {
            index += 2;
        } else if bytes[index..].starts_with(b"\\\r\n") {
            index += 3;
        } else {
            logical.push(bytes[index]);
            index += 1;
        }
    }
    // Clang accepts horizontal whitespace before an escaped newline as an
    // extension. Do not approximate that extension or re-splice across an
    // already consumed physical-line boundary: refuse either ambiguity before
    // comments or literals can hide it from the token checks.
    for (index, byte) in logical.iter().enumerate() {
        if *byte == b'\\' {
            let mut next = index + 1;
            while logical
                .get(next)
                .is_some_and(|byte| matches!(byte, b' ' | b'\t'))
            {
                next += 1;
            }
            if logical
                .get(next)
                .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
            {
                return Err(error("ambiguous escaped source newline"));
            }
        }
    }
    Ok(logical)
}

/// Return the first byte after an ordinary string/character escape. Universal
/// escapes are admitted only here, inside a literal; they cannot construct an
/// identifier, directive, attribute or assembler keyword.
fn literal_escape_end(bytes: &[u8], start: usize) -> Result<usize, NativeCompileRefusal> {
    let escaped = *bytes
        .get(start + 1)
        .ok_or_else(|| error("unfinished literal escape"))?;
    match escaped {
        b'\'' | b'"' | b'?' | b'\\' | b'a' | b'b' | b'f' | b'n' | b'r' | b't' | b'v' => {
            Ok(start + 2)
        }
        b'0'..=b'7' => {
            let mut end = start + 2;
            while end < start + 4
                && bytes
                    .get(end)
                    .is_some_and(|byte| matches!(byte, b'0'..=b'7'))
            {
                end += 1;
            }
            Ok(end)
        }
        b'x' => {
            let mut end = start + 2;
            while bytes.get(end).is_some_and(u8::is_ascii_hexdigit) {
                end += 1;
            }
            if end == start + 2 {
                Err(error("hexadecimal literal escape has no digits"))
            } else {
                Ok(end)
            }
        }
        b'u' | b'U' => {
            let end = start + 2 + if escaped == b'u' { 4 } else { 8 };
            if bytes
                .get(start + 2..end)
                .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
            {
                Ok(end)
            } else {
                Err(error("universal literal escape has incomplete digits"))
            }
        }
        _ => Err(error("unsupported literal escape")),
    }
}

/// Keep literal operands for directive parsing while masking literals and
/// comments in a second view for token admission. Escaped quotes cannot expose
/// a comment marker or hide a later real directive. Original source bytes are
/// still what the caller captures, keys and passes to the compiler.
fn lexical_views(mut clean: Vec<u8>) -> Result<(Vec<u8>, Vec<u8>), NativeCompileRefusal> {
    let mut tokens = clean.clone();
    let mut index = 0;
    while index < clean.len() {
        if clean[index..].starts_with(b"//") {
            while index < clean.len() && clean[index] != b'\n' {
                if clean[index] != b'\r' {
                    clean[index] = b' ';
                    tokens[index] = b' ';
                }
                index += 1;
            }
        } else if clean[index..].starts_with(b"/*") {
            clean[index..index + 2].fill(b' ');
            tokens[index..index + 2].fill(b' ');
            index += 2;
            let mut ended = false;
            while index < clean.len() {
                if clean[index..].starts_with(b"*/") {
                    clean[index..index + 2].fill(b' ');
                    tokens[index..index + 2].fill(b' ');
                    index += 2;
                    ended = true;
                    break;
                }
                // A whole block comment becomes whitespace, including its
                // embedded physical newlines. Keeping those newlines here
                // could hide a continued directive, or manufacture one after
                // preceding code on the same logical line.
                clean[index] = b' ';
                tokens[index] = b' ';
                index += 1;
            }
            if !ended {
                return Err(error("unterminated source comment"));
            }
        } else if clean[index..].starts_with(b"R\"") {
            return Err(error(
                "raw string literals are outside the compiler profile",
            ));
        } else if (clean[index].is_ascii_digit()
            && (index == 0
                || (!clean[index - 1].is_ascii_alphanumeric()
                    && !matches!(clean[index - 1], b'_' | b'$'))))
            || (clean[index] == b'.' && clean.get(index + 1).is_some_and(u8::is_ascii_digit))
        {
            // Preprocessing numbers can contain apostrophes even when they
            // are not valid numeric literals. A macro can discard such a
            // token before the compiler validates it, so two apparent quote
            // marks must never hide real code between macro invocations.
            index += 1;
            while index < clean.len() {
                if clean[index] == b'\'' {
                    return Err(error("numeric separators are outside the compiler profile"));
                }
                if clean[index..].starts_with(b"R\"") {
                    return Err(error(
                        "raw string literals are outside the compiler profile",
                    ));
                }
                if clean[index].is_ascii_alphanumeric()
                    || matches!(clean[index], b'_' | b'$' | b'.')
                    || (matches!(clean[index], b'+' | b'-')
                        && matches!(clean[index - 1], b'e' | b'E' | b'p' | b'P'))
                {
                    index += 1;
                } else {
                    break;
                }
            }
        } else if matches!(clean[index], b'\'' | b'"') {
            let delimiter = clean[index];
            if delimiter == b'\''
                && index > 0
                && (clean[index - 1].is_ascii_alphanumeric() || clean[index - 1] == b'_')
            {
                // A C++ numeric separator is not a character-literal opener.
                // Mistaking two separators for a pair of quotes could hide
                // real code between them from the forbidden-token view.
                let prefix_start = clean[..index]
                    .iter()
                    .rposition(|byte| !byte.is_ascii_alphanumeric() && *byte != b'_')
                    .map_or(0, |position| position + 1);
                if !matches!(&clean[prefix_start..index], b"L" | b"u" | b"U" | b"u8") {
                    return Err(error("numeric separators are outside the compiler profile"));
                }
            }
            tokens[index] = b' ';
            index += 1;
            let mut ended = false;
            while index < clean.len() {
                if clean[index] == delimiter {
                    tokens[index] = b' ';
                    index += 1;
                    ended = true;
                    break;
                }
                if matches!(clean[index], b'\n' | b'\r') {
                    return Err(error("unspliced multiline source literal"));
                }
                let end = if clean[index] == b'\\' {
                    literal_escape_end(&clean, index)?
                } else {
                    index + 1
                };
                tokens[index..end].fill(b' ');
                index = end;
            }
            if !ended {
                return Err(error("unterminated source literal"));
            }
        } else {
            index += 1;
        }
    }
    Ok((clean, tokens))
}

/// GNU attributes common to ordinary C/C++ headers do not add compiler inputs.
/// Admit their complete literal spelling before the generic extension-token
/// check. An incomplete or macro-parameterized group cannot establish that
/// fact and stays outside the profile; the original bytes are never rewritten.
fn mask_ordinary_attributes(clean: &[u8], tokens: &mut [u8]) -> Result<(), NativeCompileRefusal> {
    struct Attribute<'a> {
        source: &'a [u8],
        position: usize,
    }

    impl<'a> Attribute<'a> {
        fn space(&mut self) {
            while self
                .source
                .get(self.position)
                .is_some_and(u8::is_ascii_whitespace)
            {
                self.position += 1;
            }
        }

        fn take(&mut self, byte: u8) -> bool {
            self.space();
            if self.source.get(self.position) == Some(&byte) {
                self.position += 1;
                true
            } else {
                false
            }
        }

        fn require(&mut self, byte: u8) -> Result<(), NativeCompileRefusal> {
            if self.take(byte) {
                Ok(())
            } else {
                Err(error("GNU attribute needs a complete literal group"))
            }
        }

        fn word(&mut self) -> Result<&'a str, NativeCompileRefusal> {
            self.space();
            let start = self.position;
            while self
                .source
                .get(self.position)
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            {
                self.position += 1;
            }
            if self.position == start || self.source[start].is_ascii_digit() {
                return Err(error("GNU attribute needs a literal name"));
            }
            let word = std::str::from_utf8(&self.source[start..self.position]).map_err(error)?;
            Ok(attribute_spelling(word))
        }

        fn number(&mut self) -> Result<(), NativeCompileRefusal> {
            self.space();
            let start = self.position;
            while self
                .source
                .get(self.position)
                .is_some_and(u8::is_ascii_digit)
            {
                self.position += 1;
            }
            if self.position == start || self.position - start > 10 {
                return Err(error("GNU attribute needs a bounded literal integer"));
            }
            Ok(())
        }

        fn string(&mut self) -> Result<&'a [u8], NativeCompileRefusal> {
            self.require(b'"')?;
            let start = self.position;
            while let Some(byte) = self.source.get(self.position) {
                if *byte == b'"' {
                    let value = &self.source[start..self.position];
                    self.position += 1;
                    return Ok(value);
                }
                if !byte.is_ascii() || byte.is_ascii_control() || *byte == b'\\' {
                    break;
                }
                self.position += 1;
            }
            Err(error("GNU attribute needs an ordinary literal string"))
        }

        fn attribute(&mut self) -> Result<(), NativeCompileRefusal> {
            match self.word()? {
                "always_inline" | "artificial" | "cold" | "const" | "flatten" | "hot" | "leaf"
                | "malloc" | "may_alias" | "noinline" | "noreturn" | "nothrow" | "packed"
                | "pure" | "returns_nonnull" | "transparent_union" | "unused" | "used"
                | "warn_unused_result" | "weak" => {}
                "aligned" | "constructor" | "destructor" => {
                    if self.take(b'(') {
                        self.number()?;
                        self.require(b')')?;
                    }
                }
                "alloc_align" | "format_arg" | "vector_size" => {
                    self.require(b'(')?;
                    self.number()?;
                    self.require(b')')?;
                }
                "alloc_size" => {
                    self.require(b'(')?;
                    self.number()?;
                    if self.take(b',') {
                        self.number()?;
                    }
                    self.require(b')')?;
                }
                "nonnull" => {
                    if self.take(b'(') {
                        self.number()?;
                        let mut arguments = 1;
                        while self.take(b',') {
                            if arguments >= 32 {
                                return Err(error("GNU attribute argument count exceeds bound"));
                            }
                            self.number()?;
                            arguments += 1;
                        }
                        self.require(b')')?;
                    }
                }
                "visibility" => {
                    self.require(b'(')?;
                    if !matches!(
                        self.string()?,
                        b"default" | b"hidden" | b"protected" | b"internal"
                    ) {
                        return Err(error("unsupported GNU visibility attribute"));
                    }
                    self.require(b')')?;
                }
                "format" => {
                    self.require(b'(')?;
                    if !matches!(
                        self.word()?,
                        "printf" | "scanf" | "strftime" | "strfmon" | "gnu_printf" | "gnu_scanf"
                    ) {
                        return Err(error("unsupported GNU format attribute"));
                    }
                    self.require(b',')?;
                    self.number()?;
                    self.require(b',')?;
                    self.number()?;
                    self.require(b')')?;
                }
                "deprecated" => {
                    if self.take(b'(') {
                        self.string()?;
                        self.require(b')')?;
                    }
                }
                _ => {
                    return Err(error(
                        "GNU attribute is outside the ordinary object profile",
                    ));
                }
            }
            Ok(())
        }
    }

    let mut index = 0;
    while index < tokens.len() {
        if !tokens[index].is_ascii_alphanumeric() && tokens[index] != b'_' {
            index += 1;
            continue;
        }
        let start = index;
        while tokens
            .get(index)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
        {
            index += 1;
        }
        if !matches!(&tokens[start..index], b"__attribute__" | b"__attribute") {
            continue;
        }
        let mut group = Attribute {
            source: clean,
            position: index,
        };
        group.require(b'(')?;
        group.require(b'(')?;
        if !group.take(b')') {
            let mut attributes = 0;
            loop {
                if attributes >= 64 {
                    return Err(error("GNU attribute count exceeds bound"));
                }
                group.attribute()?;
                attributes += 1;
                if group.take(b')') {
                    break;
                }
                group.require(b',')?;
            }
        }
        group.require(b')')?;
        tokens[start..group.position].fill(b' ');
        index = group.position;
    }
    Ok(())
}

/// Validate one source/header and return every literal relative include name.
///
/// Includes in inactive preprocessor branches are deliberately returned too.
/// Ordinary literal escapes and LF/CRLF line-spliced macros are supported.
/// This is a conservative syntax profile, not a replacement preprocessor. The
/// caller must scan every potentially selected retained header recursively and
/// key complete directory trees, including search misses and empty roots.
///
/// # Errors
/// Refuses dynamic or escaping includes, unsupported directives, ambiguous
/// token construction, and syntax capable of unobserved reads or time inputs.
pub fn literal_includes(bytes: &[u8]) -> Result<Vec<String>, NativeCompileRefusal> {
    let (clean, mut tokens) = lexical_views(logical_source(bytes)?)?;
    mask_ordinary_attributes(&clean, &mut tokens)?;
    reject_indirect_tokens(&tokens, true)?;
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
                    || header.bytes().any(|byte| {
                        byte <= 32 || matches!(byte, b'"' | b'<' | b'>' | b'\'' | b'\\')
                    })
                {
                    return Err(error(
                        "include operand is not a bounded relative header name",
                    ));
                }
                includes.push(header.to_owned());
            }
            "define" if !ordinary_macro_definition(rest) => {
                return Err(error(
                    "macro substitution can change a literal GNU attribute",
                ));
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
    fn ordinary_gnu_attributes_keep_literal_header_and_macro_closure() {
        let source = br#"#include "types.h"
#define API __attribute__((visibility("default")))
#define NOINLINE __attribute__((__noinline__))
#define PACKED __attribute__((__packed__, __aligned__(8)))
#define PRINTF __attribute__((format(__printf__, 1, 2)))
#define PURE __attribute__ ((const, nothrow, warn_unused_result))
#define DEPRECATED __attribute__((deprecated("use the new API")))
struct PACKED record { char tag; int value; };
API NOINLINE int answer(void) { return 42; }
PRINTF int print_message(const char *, ...);
PURE int read_value(void);
void *allocate(unsigned long) __attribute__((malloc, alloc_size(1), returns_nonnull));
void *allocate_aligned(unsigned long, unsigned long)
    __attribute__((alloc_size(1, 2), alloc_align(2)));
int consume(const char *, const char *) __attribute__((nonnull(1, 2)));
char *localize(const char *) __attribute__((format_arg(1)));
typedef int vector __attribute__((vector_size(16), may_alias));
static int unused_value __attribute__((unused));
int old_api(void) DEPRECATED;
void initialize(void) __attribute__((constructor(101)));
void finalize(void) __attribute__((destructor));
int optional(void) __attribute__((weak));
int empty(void) __attribute__(());
int alternative(void) __attribute((__cold__, __noreturn__));
int joined(void) __attri\
bute__ (( /* literal group */ __hot__, aligned(16) ));
const char *ordinary_literal = "__attribute__((target(unknown)))";
/* __attribute__((target("arch=native"))) */
"#;
        assert_eq!(literal_includes(source).unwrap(), vec!["types.h"]);
        let crlf = std::str::from_utf8(source).unwrap().replace('\n', "\r\n");
        assert_eq!(literal_includes(crlf.as_bytes()).unwrap(), vec!["types.h"]);
        for visibility in ["default", "hidden", "protected", "internal"] {
            let source =
                format!("int answer(void) __attribute__((__visibility__(\"{visibility}\")));");
            assert!(literal_includes(source.as_bytes()).is_ok(), "{source}");
        }
    }

    #[test]
    fn gnu_attribute_admission_refuses_unclosed_groups_and_nonliteral_operands() {
        for source in [
            "#define ATTR __attribute__\n",
            "#define ATTR(name) __attribute__((name))\n",
            "#define ALIGN(n) __attribute__((aligned(n)))\n",
            "int value __attribute__((aligned(sizeof(int))));",
            "int value __attribute__((aligned(1 << 4)));",
            "int value __attribute__((aligned(99999999999)));",
            "int value __attribute__((unused()));",
            "int value __attribute__((packed,));",
            "int value __attribute__((packed);",
            "int value __attribute__(packed);",
            "int value __attribute__((visibility(\"hid\" \"den\")));",
            "int value __attribute__((visibility(\"h\\x69dden\")));",
            "int value __attribute__((visibility(\"unknown\")));",
            "int value __attribute__((section(\".custom\")));",
            "int value __attribute__((alias(\"other\")));",
            "int value __attribute__((ifunc(\"resolver\")));",
            "int value __attribute__((target(\"arch=native\")));",
            "int value __attribute__((unused, target(\"arch=native\")));",
            "int value __attribute__((deprecated(__TIMESTAMP__)));",
            "int value __attribute__((format(custom, 1, 2)));",
            "int value __attribute__((format(printf, 1, INDEX)));",
            "int value __attribute__((nonnull(1, POSITION)));",
            "int value __attribute__((alloc_size(1, 2, 3)));",
            "int value __attribute__((vector_size(16), unknown));",
            "int value __attribute__((unused)); __asm__(\".incbin secret\");",
            "#define TYPE __attribute__((unused))\n#include HEADER\n",
        ] {
            assert!(
                literal_includes(source.as_bytes()).is_err(),
                "admitted {source}"
            );
        }
        let attributes = format!(
            "int value __attribute__(({}));",
            vec!["unused"; 65].join(",")
        );
        assert!(literal_includes(attributes.as_bytes()).is_err());
        let arguments = format!(
            "int value __attribute__((nonnull({})));",
            vec!["1"; 33].join(",")
        );
        assert!(literal_includes(arguments.as_bytes()).is_err());
    }

    #[test]
    fn macro_definitions_cannot_change_admitted_attribute_names_or_operands() {
        for definition in [
            "unused external_source_symbol(language=\"Swift\")",
            "__aligned__ unknown",
            "visibility unknown",
            "printf custom",
            "__printf__ custom",
            "__attribute__ (())",
            "__attribute(x) x",
            "ATTR(unused) __attribute__((unused))",
            "ATTR(first, __visibility__, ...) first",
            "ATTR(printf) __attribute__((format(printf, 1, 2)))",
            " unused=external_source_symbol",
            "/**/unused=external_source_symbol",
        ] {
            assert!(
                !ordinary_macro_definition(definition),
                "admitted {definition}"
            );
            let source = format!("#define {definition}\n");
            assert!(
                literal_includes(source.as_bytes()).is_err(),
                "admitted {source}"
            );
        }
        for definition in [
            "API __attribute__((visibility(\"hidden\")))",
            "PACKED __attribute__((packed))",
            "VALUE 42",
            "ADD(a, b) ((a) + (b))",
            "__always_inline inline __attribute__((__always_inline__))",
        ] {
            assert!(
                ordinary_macro_definition(definition),
                "refused {definition}"
            );
            let source = format!("#define {definition}\n");
            assert!(
                literal_includes(source.as_bytes()).is_ok(),
                "refused {source}"
            );
        }
    }

    #[test]
    fn ordinary_literal_escapes_and_spliced_macros_preserve_literal_include_closure() {
        let source = br#"#inc\
lude "nested/val\
ue.h"
#define ADD(a,b) \
    ((a) + \
     (b))
const char *text = "line\n\"quote\"\\path\t\x41\101\u0042\U00000043";
const char *controls = "\a\b\f\r\t\v\?\0\12\1234\x1234";
const char *joined = "first\
second";
char quote = '\'';
char slash = '\\';
char hex = '\x41';
char octal = '\101';
int wide = L'\x41';
int answer(void) { return ADD(hex, octal); }
"#;
        assert_eq!(literal_includes(source).unwrap(), vec!["nested/value.h"]);
        let crlf = std::str::from_utf8(source).unwrap().replace('\n', "\r\n");
        assert_eq!(
            literal_includes(crlf.as_bytes()).unwrap(),
            vec!["nested/value.h"]
        );
        assert!(
            literal_includes(br#"const char *s = "__TIMESTAMP__ asm target __has_include";"#)
                .is_ok()
        );
        assert!(
            literal_includes(b"/* __TIMESTAMP__ asm target __has_include */ int value;\n").is_ok()
        );
    }

    #[test]
    fn splicing_precedes_comments_and_escaped_quotes_cannot_hide_directives() {
        assert_eq!(
            literal_includes(b"// ordinary continued comment \\\n#include \"../not-a-read.h\"\n#include \"actual.h\"\n").unwrap(),
            vec!["actual.h"]
        );
        assert_eq!(
            literal_includes(b"/* comment *\\\n/ #include \"actual.h\"\n").unwrap(),
            vec!["actual.h"]
        );
        assert_eq!(
            literal_includes(
                br#"/\
/ continued comment \
#include "hidden.h"
/\
* comment *\
/ #include <actual.h>
"#
            )
            .unwrap(),
            vec!["actual.h"]
        );
        assert_eq!(
            literal_includes(
                br#"const char *s = "\"/* decoy */\"";
#include "actual.h"
"#
            )
            .unwrap(),
            vec!["actual.h"]
        );
        for source in [
            "const char *s = __TIMES\\\nTAMP__;\n",
            "#if __has_\\\ninclude(\"outside.h\")\n#endif\n",
            "_Pra\\\ngma(\"GCC dependency outside\")\n",
            "__a\\\nsm__(\".incbin outside\");\n",
            "__attri\\\nbute__((target(\"arch=native\"))) int f(void);\n",
            "#inc\\\nlude \"../outside.h\"\n",
            "#inc\\\nlude HEADER\n",
            "#include \".\\\n./escape.h\"\n",
            "#define JOIN(a,b) a #\\\n# b\n",
            "#define X \\u005f\\u005fTIMESTAMP__\n",
            "int \\u00\\\n61nswer;\n",
            "%\\\n:include <outside.h>\n",
            "auto value = R\\\n\"(raw)\";\n",
            "int x=1'0; const char *s=__TIMESTAMP__; int y=1'0;\n",
            "int x=0xA'B; __asm__(\".incbin outside\"); int y=0xA'B;\n",
            "#define IGNORE(...)\nIGNORE(1e+'0) const char *s=__TIMESTAMP__; IGNORE(1e+'0)\n",
            "#define IGNORE(...)\nIGNORE(.1p-L'0) __asm__(\".incbin outside\"); IGNORE(.1p-L'0)\n",
        ] {
            assert!(
                literal_includes(source.as_bytes()).is_err(),
                "admitted {source}"
            );
        }
        assert!(
            literal_includes(
                br#"const char *s = "\"/*";
#include "../outside.h"
"#
            )
            .is_err()
        );
    }

    #[test]
    fn unsupported_escape_shapes_and_escaped_include_names_are_refused() {
        for source in [
            br#"#include "nested\x2fvalue.h""#.as_slice(),
            br#"#include "nested\\value.h""#,
            br#"const char *s="\x";"#,
            br#"const char *s="\u12";"#,
            br#"const char *s="\U0012";"#,
            br#"const char *s="\z";"#,
            br#"const char *s="\e";"#,
            br#"const char *s="\N{LOW LINE}";"#,
            br#"const char *s="unterminated\";"#,
            b"const char *s=\"unspliced\nline\";",
            b"/* *\\ \n/ __asm__(\".incbin outside\"); /* */",
            b"/* *\\\t\r\n/ __asm__(\".incbin outside\"); /* */",
            b"/* *??/\n/ __asm__(\".incbin outside\"); /* */",
            b"// ambiguous \\\\\n\nint value;\n",
        ] {
            assert!(literal_includes(source).is_err(), "admitted {source:?}");
        }
    }

    #[test]
    fn multiline_block_comments_cannot_hide_directives_or_create_new_ones() {
        for source in [
            "# /* first line\nsecond line */ include \"value.h\"\n",
            "#include /* first line\nsecond line */ \"value.h\"\n",
            "/* first line\nsecond line */ #include \"value.h\"\n",
            "# /* first line\r\nsecond line */ inc\\\r\nlude \"value.h\"\r\n",
        ] {
            assert_eq!(
                literal_includes(source.as_bytes()).unwrap(),
                vec!["value.h"],
                "{source}"
            );
        }
        for source in [
            "int value; /* comment\n*/ #include \"not-a-directive.h\"\n",
            "/* comment\n#include \"not-a-directive.h\"\n*/ int value;\n",
        ] {
            assert!(literal_includes(source.as_bytes()).unwrap().is_empty());
        }
        for source in [
            "# /* first line\nsecond line */ include HEADER\n",
            "# /* first line\nsecond line */ include \"../outside.h\"\n",
            "# /* first line\nsecond line */ pragma GCC dependency \"secret\"\n",
            "# /* first line\nsecond line */ embed \"secret\"\n",
            "# /* first line\nsecond line */ line 100 \"unobserved-name\"\n",
        ] {
            assert!(
                literal_includes(source.as_bytes()).is_err(),
                "admitted {source}"
            );
        }
    }

    #[test]
    fn extension_continuations_cannot_hide_new_directives() {
        for whitespace in [" ", "\t", " \t "] {
            for ending in ["\n", "\r\n"] {
                for prefix in [
                    "// comment ",
                    "/* comment ",
                    "#define VALUE ",
                    "const char *value = \"",
                ] {
                    let source = format!("{prefix}\\{whitespace}{ending}#include \"hidden.h\"\n");
                    assert!(
                        literal_includes(source.as_bytes()).is_err(),
                        "admitted {source}"
                    );
                }
            }
        }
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
