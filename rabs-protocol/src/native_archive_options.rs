//! Shared admission grammar for fresh deterministic native archives.
//!
//! The key planner and the closed-execution sandbox must agree on the exact
//! archive operand. `cc` build scripts can put `ARFLAGS` before their `cqD`
//! operation, and both archivers also accept dashed option groups. Combining or
//! reordering those strings would change the invocation that actually runs.
//! This parser only locates the operands; it never rewrites the original argv.
//!
//! GNU ar accepts another undashed option group while no operation has been
//! selected (`D cqD`). LLVM ar accepts only the first undashed option group;
//! subsequent undashed strings are operands even when that group was only `D`.
//! The selected captured executable's name chooses that grammar. Its actual
//! content identity and independent execution remain coordinator obligations.

/// Locate the destination in the full argv of an admitted fresh archive.
///
/// Accepted operations contain exactly `r`, `c`, `s`, `D`, or `q`, `c`, `D`.
/// Their order and grouping can vary, and a separate `D` modifier can precede
/// an already deterministic operation as it does with `ARFLAGS=D`. The first
/// operand is the archive; at least one following object operand is required.
/// Paths, executable custody, input types, destination absence and environment
/// are validated by the caller, not granted by successful option parsing.
///
/// # Errors
/// Refuses non-deterministic, destructive, indexing-only, thin, plugin, response
/// and other unsupported modes without guessing at their operand positions.
pub fn fresh_archive_output_index(argv: &[String]) -> Result<usize, &'static str> {
    let gnu = match argv.first().and_then(|tool| tool.rsplit('/').next()) {
        Some("ar") => true,
        Some("llvm-ar") => false,
        _ => return Err("only captured ar or llvm-ar option syntax is supported"),
    };
    let mut operation = None;
    let mut create = false;
    let mut symbols = false;
    let mut deterministic = false;
    let mut output = 1;
    for argument in argv.iter().skip(1) {
        let dashed = argument.starts_with('-');
        if !dashed && output != 1 && (!gnu || operation.is_some() || symbols) {
            break;
        }
        let options = argument.strip_prefix('-').unwrap_or(argument);
        if options.is_empty() {
            return Err("an archive option group cannot be empty");
        }
        let mut group = 0_u8;
        for option in options.bytes() {
            let bit = match option {
                b'r' => 1,
                b'q' => 2,
                b'c' => 4,
                b's' => 8,
                b'D' => 16,
                _ => return Err("unsupported native archive option"),
            };
            if group & bit != 0 {
                return Err("duplicate option within an archive option group");
            }
            group |= bit;
            match option {
                b'r' | b'q' => {
                    if operation.replace(option).is_some() {
                        return Err("exactly one archive creation operation is required");
                    }
                }
                b'c' => create = true,
                b's' => symbols = true,
                b'D' => deterministic = true,
                _ => unreachable!("option was checked above"),
            }
        }
        output += 1;
    }
    if !create
        || !deterministic
        || !matches!(
            (operation, symbols),
            (Some(b'r'), true) | (Some(b'q'), false)
        )
    {
        return Err("only explicit deterministic rcsD or fresh cqD creation is admitted");
    }
    if argv.len().saturating_sub(output) < 2 {
        return Err("an archive destination and at least one object are required");
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(tool: &str, options: &[&str]) -> Vec<String> {
        std::iter::once(tool)
            .chain(options.iter().copied())
            .chain(["/__rabs/out/cargo/libnative.a", "first.o", "second.o"])
            .map(String::from)
            .collect()
    }

    #[test]
    fn exact_portable_option_groups_keep_the_operand_boundary() {
        for tool in ["/__rabs/toolchain/bin/ar", "/__rabs/toolchain/bin/llvm-ar"] {
            for options in [
                vec!["rcsD"],
                vec!["crsD"],
                vec!["-crsD"],
                vec!["rDcs"],
                vec!["cqD"],
                vec!["-D", "-cqD"],
                vec!["D", "-cqD"],
                vec!["cqD", "-D"],
                vec!["cq", "-D"],
                vec!["-c", "-q", "-D"],
                vec!["r", "-c", "-s", "-D"],
                vec!["rcs", "-D"],
            ] {
                let argv = args(tool, &options);
                assert_eq!(
                    fresh_archive_output_index(&argv),
                    Ok(options.len() + 1),
                    "{argv:?}"
                );
            }
        }
    }

    #[test]
    fn gnu_prefix_modifiers_are_not_llvm_positional_operands() {
        for options in [vec!["D", "cqD"], vec!["D", "cq"], vec!["-D", "crsD"]] {
            assert_eq!(
                fresh_archive_output_index(&args("ar", &options)),
                Ok(options.len() + 1)
            );
            assert!(fresh_archive_output_index(&args("llvm-ar", &options)).is_err());
        }
        // Once an undashed operation was parsed, another bare D is the
        // archive operand. It must not be silently removed as a modifier.
        for tool in ["ar", "llvm-ar"] {
            assert_eq!(
                fresh_archive_output_index(&args(tool, &["cqD", "D"])),
                Ok(2)
            );
            assert!(fresh_archive_output_index(&args(tool, &["cq", "D"])).is_err());
        }
    }

    #[test]
    fn unsupported_or_ambiguous_modes_never_guess_an_output() {
        for tool in ["ar", "llvm-ar"] {
            for options in [
                vec!["rcs"],
                vec!["rcsU"],
                vec!["rcsDT"],
                vec!["rcsDP"],
                vec!["rcsDL"],
                vec!["rcsDS"],
                vec!["rcsDu"],
                vec!["rcsDD"],
                vec!["qD"],
                vec!["sD"],
                vec!["D"],
                vec!["-M"],
                vec!["--plugin"],
                vec!["--thin"],
                vec!["--"],
                vec!["-"],
                vec![""],
                vec!["@options.rsp"],
                vec!["-r", "-q", "-c", "-s", "-D"],
                vec!["cqD", "-q"],
                vec!["cqD", "-s"],
                vec!["cqD", "-U"],
                vec!["D", "s", "cq"],
            ] {
                let argv = args(tool, &options);
                assert!(fresh_archive_output_index(&argv).is_err(), "{argv:?}");
            }
            for argv in [vec![tool], vec![tool, "cqD"], vec![tool, "cqD", "out.a"]] {
                let argv = argv.into_iter().map(String::from).collect::<Vec<_>>();
                assert!(fresh_archive_output_index(&argv).is_err(), "{argv:?}");
            }
        }
        assert!(fresh_archive_output_index(&args("custom-ar", &["cqD"])).is_err());
        assert!(fresh_archive_output_index(&[]).is_err());
    }
}
