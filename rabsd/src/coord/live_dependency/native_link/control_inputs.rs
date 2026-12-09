//! File-valued GNU linker options that do not contribute ordinary input
//! sections. Their bytes still affect the linked artifact and belong in the
//! input manifest. This parser consumes only the documented complete option
//! spellings; GNU's version-dependent abbreviation resolution stays local.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    SymbolsOnly,
    RetainSymbols,
    ExportDynamicSymbols,
}

impl Kind {
    pub(crate) fn flag(self) -> &'static str {
        match self {
            Self::SymbolsOnly => "--just-symbols",
            Self::RetainSymbols => "--retain-symbols-file",
            Self::ExportDynamicSymbols => "--export-dynamic-symbol-list",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ControlInput<'a> {
    pub(crate) kind: Kind,
    pub(crate) path: &'a str,
    pub(crate) consumed: usize,
}

fn identified(kind: Kind, path: &str, consumed: usize) -> Result<Option<ControlInput<'_>>, String> {
    if path.is_empty() {
        return Err(format!("{} requires a nonempty file path", kind.flag()));
    }
    // GNU lang_add_input_file expands both forms through ld_sysroot before
    // opening symbol objects. Neither names the literal workspace file.
    if kind == Kind::SymbolsOnly && (path.starts_with('=') || path.starts_with("$SYSROOT")) {
        return Err("sysroot-relative symbol input requires a captured sysroot".into());
    }
    Ok(Some(ControlInput {
        kind,
        path,
        consumed,
    }))
}

/// Parse one file-valued option after response-file and CC-driver expansion.
/// Joined/separate operands and GNU's supported dash forms are accepted.
/// A possible abbreviation must not fall through as a content-free flag, or
/// collide with the complete spelling of an option GNU considers ambiguous.
pub(crate) fn parse(args: &[String], index: usize) -> Result<Option<ControlInput<'_>>, String> {
    let Some(arg) = args.get(index) else {
        return Ok(None);
    };
    let separate = |kind| {
        let path = args
            .get(index + 1)
            .filter(|path| !path.is_empty())
            .ok_or_else(|| format!("{arg} requires a nonempty file path"))?;
        identified(kind, path, 2)
    };
    if let Some(path) = arg.strip_prefix("-R") {
        if path.is_empty() {
            return separate(Kind::SymbolsOnly);
        }
        // getopt preserves a short option's leading '=', but GNU input
        // discovery then expands it through the sysroot. Reject that form.
        return identified(Kind::SymbolsOnly, path, 1);
    }
    let Some(name_and_value) = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-')) else {
        return Ok(None);
    };
    let (name, joined) = match name_and_value.split_once('=') {
        Some((name, value)) => (name, Some(value)),
        None => (name_and_value, None),
    };
    // These are complete options in their own right, not abbreviations of
    // one of the file-valued options below. Keep their existing semantics.
    if matches!(arg.as_str(), "-r" | "-e")
        || matches!(name, "export-dynamic" | "export-dynamic-symbol")
        || name.is_empty()
    {
        return Ok(None);
    }
    for kind in [
        Kind::SymbolsOnly,
        Kind::RetainSymbols,
        Kind::ExportDynamicSymbols,
    ] {
        let full_name = &kind.flag()[2..];
        if name == full_name {
            // GNU marks this option EXACTLY_TWO_DASHES. With one dash,
            // getopt parses `-e` followed by an entry-point name instead.
            if kind == Kind::ExportDynamicSymbols && !arg.starts_with("--") {
                return Err("single-dash export-list spelling conflicts with GNU ld -e".into());
            }
            return match joined {
                Some(path) => identified(kind, path, 1),
                None => separate(kind),
            };
        }
        if full_name.starts_with(name) {
            return Err(format!(
                "abbreviated linker control option {arg} requires linker-specific resolution"
            ));
        }
    }
    Ok(None)
}

/// GNU symbol-only inputs can be relocatables or executables; ld rejects DSOs.
/// Archives, scripts and plugin-managed bitcode need additional discovery;
/// do not mistake their container bytes for the complete symbol closure.
pub(crate) fn ordinary_symbol_object(bytes: &[u8]) -> bool {
    bytes.len() >= 20
        && &bytes[..4] == b"\x7fELF"
        && matches!(bytes[4], 1 | 2)
        && match bytes[5] {
            1 => matches!(bytes[16..18], [1..=2, 0]),
            2 => matches!(bytes[16..18], [0, 1..=2]),
            _ => false,
        }
        && [
            &b".gnu.lto_"[..],
            &b".llvmbc"[..],
            &b".llvm.lto"[..],
            &b".llvm.offloading"[..],
            &b".gnu.offload_lto_"[..],
            &b".gnu_object_only"[..],
        ]
        .iter()
        .all(|marker| !bytes.windows(marker.len()).any(|part| part == *marker))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_spellings_consume_only_their_file_operand() {
        for kind in [
            Kind::SymbolsOnly,
            Kind::RetainSymbols,
            Kind::ExportDynamicSymbols,
        ] {
            for dash in ["-", "--"] {
                let flag = format!("{dash}{}", &kind.flag()[2..]);
                let args = vec![flag.clone(), "symbols file".into(), "next.o".into()];
                if kind == Kind::ExportDynamicSymbols && dash == "-" {
                    assert!(parse(&args, 0).is_err());
                    assert!(parse(&[format!("{flag}=symbols")], 0).is_err());
                    continue;
                }
                assert_eq!(
                    parse(&args, 0).unwrap(),
                    Some(ControlInput {
                        kind,
                        path: "symbols file",
                        consumed: 2,
                    })
                );
                let args = vec![format!("{flag}=symbols=file"), "next.o".into()];
                assert_eq!(
                    parse(&args, 0).unwrap(),
                    Some(ControlInput {
                        kind,
                        path: "symbols=file",
                        consumed: 1,
                    })
                );
                assert!(parse(std::slice::from_ref(&flag), 0).is_err());
                assert!(parse(&[format!("{flag}=")], 0).is_err());
            }
        }
        for (args, path, consumed) in [
            (vec!["-R", "symbols.o", "next.o"], "symbols.o", 2),
            (vec!["-Rsymbols.o", "next.o"], "symbols.o", 1),
            (vec!["-R./=symbols.o", "next.o"], "./=symbols.o", 1),
        ] {
            let args = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
            assert_eq!(
                parse(&args, 0).unwrap(),
                Some(ControlInput {
                    kind: Kind::SymbolsOnly,
                    path,
                    consumed,
                })
            );
        }
    }

    #[test]
    fn sysroot_symbol_spellings_cannot_be_mistaken_for_literal_files() {
        for args in [
            vec!["-R=symbols.o"],
            vec!["-R$SYSROOT/symbols.o"],
            vec!["-R", "=symbols.o"],
            vec!["--just-symbols==symbols.o"],
            vec!["--just-symbols=$SYSROOT/symbols.o"],
            vec!["--just-symbols", "$SYSROOT/symbols.o"],
        ] {
            let args = args.into_iter().map(str::to_owned).collect::<Vec<_>>();
            assert!(parse(&args, 0).unwrap_err().contains("sysroot"), "{args:?}");
        }
        // Selection lists are read directly, without BFD's input-file
        // sysroot expansion. A literal leading '=' stays an ordinary name.
        let args = vec!["--retain-symbols-file==symbols.list".into()];
        assert_eq!(parse(&args, 0).unwrap().unwrap().path, "=symbols.list");
    }

    #[test]
    fn abbreviations_cannot_escape_capture_or_alias_other_options() {
        for arg in [
            "--j=symbols.o",
            "-just-sym",
            "--retain-symbols=symbols",
            "-retain=symbols",
            "--export-dynamic-symbol-l=symbols",
            "--export-dynamic-s=symbols",
            "--r=symbols",
        ] {
            assert!(parse(&[arg.into(), "symbols".into()], 0).is_err(), "{arg}");
        }
        for arg in [
            "-r",
            "-e",
            "--export-dynamic",
            "-export-dynamic",
            "--export-dynamic-symbol=some_symbol",
            "-export-dynamic-symbol",
            "--entry=value",
            "--relocatable",
            "--no-export-dynamic",
            "--rpath=runtime",
            "input.o",
            "--",
        ] {
            assert_eq!(
                parse(&[arg.into(), "next.o".into()], 0).unwrap(),
                None,
                "{arg}"
            );
        }
    }

    #[test]
    fn symbol_only_inputs_include_elf_executables_but_exclude_nested_discovery() {
        for class in [1, 2] {
            for order in [1, 2] {
                for kind in 1..=3 {
                    let mut bytes = vec![0; 64];
                    bytes[..4].copy_from_slice(b"\x7fELF");
                    bytes[4] = class;
                    bytes[5] = order;
                    bytes[if order == 1 { 16 } else { 17 }] = kind;
                    if kind == 3 {
                        assert!(
                            !ordinary_symbol_object(&bytes),
                            "GNU ld refuses --just-symbols on ET_DYN"
                        );
                        continue;
                    }
                    assert!(ordinary_symbol_object(&bytes));
                    for marker in [
                        &b".gnu.lto_program"[..],
                        &b".llvmbc"[..],
                        &b".llvm.lto"[..],
                        &b".llvm.offloading"[..],
                        &b".gnu.offload_lto_program"[..],
                        &b".gnu_object_only"[..],
                    ] {
                        let mut plugin_input = bytes.clone();
                        plugin_input.extend_from_slice(marker);
                        assert!(!ordinary_symbol_object(&plugin_input));
                    }
                }
            }
        }
        for bytes in [
            &b"!<arch>\n"[..],
            &b"!<thin>\n"[..],
            &b"INPUT(other.o)"[..],
            &b"BC\xc0\xde"[..],
            &b"\x7fELF"[..],
        ] {
            assert!(!ordinary_symbol_object(bytes));
        }
    }
}
