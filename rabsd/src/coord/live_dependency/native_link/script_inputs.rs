//! File-bearing GNU linker-script commands for the bounded local-input lane.
//!
//! This parser discovers file operands; it does not evaluate section layouts
//! or claim to replace the linker's grammar. Search-changing commands and
//! operands requiring implicit library/sysroot discovery are refused.

const MAX_SCRIPT_BYTES: usize = 4 * 1024 * 1024;
const MAX_TOKENS: usize = 16_384;
const MAX_INPUTS: usize = 4096;
const MAX_LIST_DEPTH: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DependencyKind {
    Include,
    Input,
    Startup,
    SearchDir,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Dependency {
    pub(crate) kind: DependencyKind,
    pub(crate) path: String,
}

#[derive(Debug, Clone, Copy)]
enum Token<'a> {
    Word(&'a str, bool),
    Delimiter(u8),
}

fn tokens(source: &str) -> Result<Vec<Token<'_>>, String> {
    let bytes = source.as_bytes();
    let mut result = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        if bytes[index..].starts_with(b"/*") {
            let end = bytes[index + 2..]
                .windows(2)
                .position(|pair| pair == b"*/")
                .ok_or("unterminated linker-script comment")?;
            index += end + 4;
            continue;
        }
        if result.len() >= MAX_TOKENS {
            return Err("linker-script token count exceeds bound".into());
        }
        if bytes[index] == b'"' {
            let start = index + 1;
            index = start;
            while index < bytes.len() && bytes[index] != b'"' {
                if bytes[index].is_ascii_control() || bytes[index] == b'\\' {
                    return Err("unsupported control or escape in linker-script string".into());
                }
                index += 1;
            }
            if index == bytes.len() {
                return Err("unterminated linker-script string".into());
            }
            result.push(Token::Word(&source[start..index], true));
            index += 1;
        } else if b"(){};,=".contains(&bytes[index]) {
            result.push(Token::Delimiter(bytes[index]));
            index += 1;
        } else {
            let start = index;
            while index < bytes.len()
                && !bytes[index].is_ascii_whitespace()
                && !b"(){};,=\"".contains(&bytes[index])
                && !bytes[index..].starts_with(b"/*")
            {
                if bytes[index].is_ascii_control() || bytes[index] == b'\\' {
                    return Err("unsupported control or escape in linker script".into());
                }
                index += 1;
            }
            result.push(Token::Word(&source[start..index], false));
        }
    }
    Ok(result)
}

fn push_input(
    result: &mut Vec<Dependency>,
    kind: DependencyKind,
    path: &str,
) -> Result<(), String> {
    if path.is_empty()
        || path.starts_with(['-', '/', '=', '$'])
        || path.contains(['*', '?', '[', ']', '\\'])
        || path.split('/').any(|part| part.is_empty() || part == "..")
    {
        return Err(format!(
            "unsupported nonlocal or searching linker-script operand {path:?}"
        ));
    }
    if result.len() >= MAX_INPUTS {
        return Err("linker-script input count exceeds bound".into());
    }
    result.push(Dependency {
        kind,
        path: path.to_owned(),
    });
    Ok(())
}

/// Parse one bounded `SEARCH_DIR(path)` command.
///
/// Only ordinary relative paths (`libs`, `./libs`, `sub/libs`) or explicit
/// canonical `/__rabs/...` paths without `..`, globs, or `$` expansions are
/// accepted here; host-absolute paths (e.g. `/usr/lib`, `/etc`) and sysroot
/// `=` prefixes are refused unless validated inside canonical bounds.
fn push_search_dir(
    tokens: &[Token<'_>],
    index: &mut usize,
    result: &mut Vec<Dependency>,
) -> Result<(), String> {
    if !matches!(tokens.get(*index), Some(Token::Delimiter(b'('))) {
        return Err("linker-script SEARCH_DIR requires parentheses".into());
    }
    *index += 1;
    let Some(Token::Word(path, _)) = tokens.get(*index) else {
        return Err("linker-script SEARCH_DIR requires a single directory operand".into());
    };
    *index += 1;
    if !matches!(tokens.get(*index), Some(Token::Delimiter(b')'))) {
        return Err("linker-script SEARCH_DIR accepts exactly one directory operand".into());
    }
    *index += 1;

    let canonical_abs = path.starts_with("/__rabs/");
    let valid_rel = !path.starts_with(['-', '/', '=', '$'])
        && path.split('/').all(|part| !part.is_empty() && part != "..");
    let valid_abs = canonical_abs
        && path
            .trim_start_matches('/')
            .split('/')
            .all(|part| !part.is_empty() && part != "..");
    if path.is_empty()
        || path.contains(['*', '?', '[', ']', '\\', '$'])
        || (!valid_rel && !valid_abs)
    {
        return Err(format!(
            "linker-script SEARCH_DIR escapes canonical bounds: {path:?}"
        ));
    }
    if result.len() >= MAX_INPUTS {
        return Err("linker-script input count exceeds bound".into());
    }
    result.push(Dependency {
        kind: DependencyKind::SearchDir,
        path: (*path).to_owned(),
    });
    Ok(())
}

fn file_list(
    tokens: &[Token<'_>],
    index: &mut usize,
    kind: DependencyKind,
    depth: usize,
    result: &mut Vec<Dependency>,
) -> Result<(), String> {
    if depth > MAX_LIST_DEPTH {
        return Err("linker-script file-list nesting exceeds bound".into());
    }
    if !matches!(tokens.get(*index), Some(Token::Delimiter(b'('))) {
        return Err("linker-script file command requires a parenthesized list".into());
    }
    *index += 1;
    loop {
        match tokens.get(*index) {
            Some(Token::Delimiter(b')')) => {
                *index += 1;
                return Ok(());
            }
            Some(Token::Delimiter(b',')) => *index += 1,
            Some(Token::Word("AS_NEEDED", false)) => {
                *index += 1;
                file_list(tokens, index, kind, depth + 1, result)?;
            }
            Some(Token::Word(path, _)) => {
                push_input(result, kind, path)?;
                *index += 1;
            }
            _ => return Err("malformed or unterminated linker-script file list".into()),
        }
    }
}

fn skip_parenthesized(tokens: &[Token<'_>], index: &mut usize) -> Result<(), String> {
    if !matches!(tokens.get(*index), Some(Token::Delimiter(b'('))) {
        return Err("linker-script command requires parentheses".into());
    }
    let mut depth = 0_usize;
    loop {
        match tokens.get(*index) {
            Some(Token::Delimiter(b'(')) => depth += 1,
            Some(Token::Delimiter(b')')) => {
                depth -= 1;
                if depth == 0 {
                    *index += 1;
                    return Ok(());
                }
            }
            Some(Token::Delimiter(b'{' | b'}')) | None => {
                return Err("unterminated linker-script expression".into());
            }
            _ => {}
        }
        if depth > MAX_LIST_DEPTH * 2 {
            return Err("linker-script expression nesting exceeds bound".into());
        }
        *index += 1;
    }
}

fn wildcard_selector(tokens: &[Token<'_>], index: &mut usize) -> Result<(), String> {
    let Some(Token::Word(pattern, false)) = tokens.get(*index) else {
        return Err("unsupported linker-script section input selector".into());
    };
    // GNU file wildcards match only already-loaded inputs; exact file names
    // can open new files. Archive:member selectors remain outside this subset.
    if !pattern.contains(['*', '?', '[']) || pattern.contains(':') {
        return Err("exact file or archive section selectors require input closure".into());
    }
    *index += 1;
    if matches!(tokens.get(*index), Some(Token::Delimiter(b'('))) {
        skip_parenthesized(tokens, index)?;
    }
    Ok(())
}

fn output_section_body(tokens: &[Token<'_>], index: &mut usize) -> Result<(), String> {
    loop {
        match tokens.get(*index) {
            Some(Token::Delimiter(b'}')) => {
                *index += 1;
                return Ok(());
            }
            Some(Token::Delimiter(b';')) => *index += 1,
            Some(Token::Word("KEEP", false)) => {
                *index += 1;
                if !matches!(tokens.get(*index), Some(Token::Delimiter(b'('))) {
                    return Err("KEEP requires a wildcard section selector".into());
                }
                *index += 1;
                wildcard_selector(tokens, index)?;
                if !matches!(tokens.get(*index), Some(Token::Delimiter(b')'))) {
                    return Err("unsupported KEEP selector".into());
                }
                *index += 1;
            }
            Some(Token::Word(
                "BYTE"
                | "SHORT"
                | "LONG"
                | "QUAD"
                | "SQUAD"
                | "FILL"
                | "ASSERT"
                | "PROVIDE"
                | "PROVIDE_HIDDEN"
                | "HIDDEN"
                | "INPUT_SECTION_FLAGS"
                | "EXCLUDE_FILE",
                false,
            )) => {
                *index += 1;
                skip_parenthesized(tokens, index)?;
            }
            Some(Token::Word("CONSTRUCTORS" | "CREATE_OBJECT_SYMBOLS", false)) => *index += 1,
            Some(Token::Word(_, _))
                if matches!(tokens.get(*index + 1), Some(Token::Delimiter(b'='))) =>
            {
                *index += 2;
                loop {
                    match tokens.get(*index) {
                        Some(Token::Delimiter(b';')) => {
                            *index += 1;
                            break;
                        }
                        Some(Token::Delimiter(b'{' | b'}')) | None => {
                            return Err("unterminated linker-script symbol assignment".into());
                        }
                        _ => *index += 1,
                    }
                }
            }
            Some(Token::Word(_, _)) => wildcard_selector(tokens, index)?,
            _ => return Err("unsupported linker-script output-section body".into()),
        }
    }
}

fn validate_section_inputs(tokens: &[Token<'_>]) -> Result<(), String> {
    let mut index = 0;
    while index < tokens.len() {
        if !matches!(tokens[index], Token::Word("SECTIONS", false)) {
            index += 1;
            continue;
        }
        index += 1;
        if !matches!(tokens.get(index), Some(Token::Delimiter(b'{'))) {
            return Err("SECTIONS requires a braced layout".into());
        }
        index += 1;
        loop {
            match tokens.get(index) {
                Some(Token::Delimiter(b'}')) => {
                    index += 1;
                    break;
                }
                Some(Token::Delimiter(b'{')) => {
                    index += 1;
                    output_section_body(tokens, &mut index)?;
                }
                Some(_) => index += 1,
                None => return Err("unterminated SECTIONS layout".into()),
            }
        }
    }
    Ok(())
}

/// Collect explicit local file dependencies in textual command order.
pub(crate) fn dependencies(bytes: &[u8]) -> Result<Vec<Dependency>, String> {
    if bytes.len() > MAX_SCRIPT_BYTES {
        return Err("linker script exceeds byte bound".into());
    }
    let source = std::str::from_utf8(bytes).map_err(|_| "non-UTF-8 linker script")?;
    let tokens = tokens(source)?;
    validate_section_inputs(&tokens)?;
    let mut result = Vec::new();
    let mut index = 0;
    let mut braces = 0_usize;
    while let Some(token) = tokens.get(index) {
        index += 1;
        match token {
            Token::Word("INCLUDE", false) => {
                if braces != 0 {
                    return Err(
                        "INCLUDE inside a braced command requires syntax-context capture".into(),
                    );
                }
                let Some(Token::Word(path, _)) = tokens.get(index) else {
                    return Err("INCLUDE requires an explicit filename".into());
                };
                push_input(&mut result, DependencyKind::Include, path)?;
                index += 1;
            }
            Token::Word("INPUT" | "GROUP" | "LIB", false) => {
                file_list(&tokens, &mut index, DependencyKind::Input, 0, &mut result)?;
            }
            Token::Word("STARTUP", false) => {
                let before = result.len();
                file_list(&tokens, &mut index, DependencyKind::Startup, 0, &mut result)?;
                if result.len() != before + 1 {
                    return Err("STARTUP requires exactly one explicit filename".into());
                }
            }
            Token::Word("SEARCH_DIR", false) => {
                if braces != 0 {
                    return Err(
                        "SEARCH_DIR inside a braced command requires syntax-context capture".into(),
                    );
                }
                push_search_dir(&tokens, &mut index, &mut result)?;
            }
            Token::Word("MAP" | "HLL" | "SYSLIB", false) => {
                return Err(
                    "linker-script command has undeclared output or library effects".into(),
                );
            }
            Token::Delimiter(b'{') => braces += 1,
            Token::Delimiter(b'}') => {
                braces = braces
                    .checked_sub(1)
                    .ok_or("unmatched linker-script brace")?;
            }
            _ => {}
        }
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collects_includes_and_grouped_inputs_without_parsing_section_layout() {
        let actual = dependencies(
            br#"/* INPUT(must-not-open.o) */
            OUTPUT_FORMAT("INPUT")
            INCLUDE "fragments/with space.ld"
            SECTIONS { .text : { *(.text) } }
            GROUP(a.o, AS_NEEDED("lib,quoted.a" local/b.a))
            STARTUP(start.o); INPUT(./last.o)
            "#,
        )
        .unwrap();
        assert_eq!(
            actual,
            [
                (DependencyKind::Include, "fragments/with space.ld"),
                (DependencyKind::Input, "a.o"),
                (DependencyKind::Input, "lib,quoted.a"),
                (DependencyKind::Input, "local/b.a"),
                (DependencyKind::Startup, "start.o"),
                (DependencyKind::Input, "./last.o"),
            ]
            .into_iter()
            .map(|(kind, path)| Dependency {
                kind,
                path: path.into()
            })
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn comments_are_whitespace_and_quoted_keywords_are_filenames() {
        let actual =
            dependencies(b"INPUT/* split */(\"AS_NEEDED\" x.o) INCLUDE/* split */next.ld").unwrap();
        assert_eq!(actual[0].path, "AS_NEEDED");
        assert_eq!(actual[1].path, "x.o");
        assert_eq!(actual[2].kind, DependencyKind::Include);
        assert_eq!(actual[2].path, "next.ld");
    }

    #[test]
    fn refuses_search_mutation_and_nonlocal_or_implicit_operands() {
        for source in [
            "SEARCH_DIR(/etc)",
            "SEARCH_DIR(/usr/lib)",
            "SEARCH_DIR(../escape)",
            "SEARCH_DIR(local/../escape)",
            "SEARCH_DIR(=/usr/lib)",
            "SEARCH_DIR($SYSROOT/lib)",
            "SEARCH_DIR(\"\")",
            "SEARCH_DIR(a b)",
            "MAP(side-effect.map)",
            "HLL(runtime)",
            "SYSLIB(native)",
            "INPUT(-lfoo)",
            "GROUP(/usr/lib/libfoo.a)",
            "INPUT(=/lib/foo.a)",
            "INPUT($SYSROOT/lib/foo.a)",
            "INCLUDE ../escape.ld",
            "INPUT(*.o)",
            "INPUT(\"\")",
        ] {
            assert!(dependencies(source.as_bytes()).is_err(), "{source}");
        }
    }

    #[test]
    fn parses_bounded_search_dir_operands_inside_workspace_or_canonical_roots() {
        let actual = dependencies(
            br#"
            SEARCH_DIR(libs)
            SEARCH_DIR("./nested/libs")
            SEARCH_DIR("/__rabs/workspace/vendor/libs")
            INPUT(helper.a)
            "#,
        )
        .unwrap();
        assert_eq!(
            actual,
            [
                (DependencyKind::SearchDir, "libs"),
                (DependencyKind::SearchDir, "./nested/libs"),
                (DependencyKind::SearchDir, "/__rabs/workspace/vendor/libs"),
                (DependencyKind::Input, "helper.a"),
            ]
            .into_iter()
            .map(|(kind, path)| Dependency {
                kind,
                path: path.into(),
            })
            .collect::<Vec<_>>()
        );
    }

    #[test]
    fn rejects_malformed_or_unbounded_scripts() {
        for source in [
            "/* unfinished",
            "INPUT(\"unfinished)",
            "INPUT(a.o",
            "INCLUDE",
            "GROUP((a.o))",
            "STARTUP(a.o b.o)",
            "INPUT(\"a\\b.o\")",
            "INPUT(a\0b.o)",
        ] {
            assert!(dependencies(source.as_bytes()).is_err(), "{source:?}");
        }
        assert!(dependencies(&vec![b' '; MAX_SCRIPT_BYTES + 1]).is_err());
        let deep = format!("INPUT({}a.o{})", "AS_NEEDED(".repeat(10), ")".repeat(10));
        assert!(dependencies(deep.as_bytes()).is_err());
        let many = format!("INPUT({})", "a.o ".repeat(MAX_INPUTS + 1));
        assert!(dependencies(many.as_bytes()).is_err());
        assert!(dependencies("x;".repeat(MAX_TOKENS).as_bytes()).is_err());
    }

    #[test]
    fn ordinary_layout_and_version_commands_have_no_file_dependencies() {
        assert!(dependencies(
            b"SECTIONS { .text : { *(.text*) } .data : { *(.data*) } } INSERT AFTER .rodata;\nVERSION { V1 { global: exported; local: *; }; }"
        ).unwrap().is_empty());
    }

    #[test]
    fn section_layouts_cannot_hide_additional_file_reads() {
        for source in [
            "SECTIONS { .text : { hidden.o(.text) } }",
            "SECTIONS { .text : { hidden.o } }",
            "SECTIONS { .text : { KEEP(hidden.o(.text)) } }",
            "SECTIONS { .text : { libhidden.a:*(.text) } }",
            "SECTIONS { .text : { KEEP(lib*.a:*(.text)) } }",
            "SECTIONS { .text : { INCLUDE fragment.ld } }",
            "MEMORY { INCLUDE regions.ld }",
        ] {
            assert!(dependencies(source.as_bytes()).is_err(), "{source}");
        }
        assert!(dependencies(
            b"SECTIONS { .text : { KEEP(*(.init)) *(.text*) other*.o(.data) EXCLUDE_FILE(skip.o) *(.bss) LONG(7); . = ALIGN(8); } }"
        ).unwrap().is_empty());
    }
}
