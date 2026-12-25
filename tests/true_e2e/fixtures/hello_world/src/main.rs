//! RCH E2E Test Fixture - Hello World Binary
//!
//! This simple binary is used to test that remote compilation produces
//! the same output as local compilation.

use hello_world::add;
use std::io::Write;
use std::process::ExitCode;

fn main() -> std::io::Result<ExitCode> {
    let mut args = std::env::args().skip(1);
    let mode = args.next();
    if mode.as_deref() == Some("--rch-publication-probe") {
        let nonce = args.next().unwrap_or_default();
        let case = args.next().unwrap_or_default();
        if nonce.len() != 32 || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Ok(ExitCode::from(2));
        }
        eprintln!("rch-publication-start {nonce}");
        publication_probe(std::path::Path::new("."), &nonce, &case)?;
        eprintln!("rch-publication-return {nonce} 17");
        return Ok(ExitCode::from(17));
    }
    if mode.as_deref() == Some("--rch-probe") {
        let nonce = args.next().unwrap_or_default();
        let Some(code) = args.next().and_then(|value| value.parse::<u8>().ok()) else {
            return Ok(ExitCode::from(2));
        };
        if nonce.len() != 32 || !nonce.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Ok(ExitCode::from(2));
        }
        // A second execution in this checkout must fail before it can
        // overwrite the first report. NUL separates even empty arguments.
        println!("rch-probe {nonce}");
        println!(
            "rch-argv {:?}",
            std::env::args().skip(1).collect::<Vec<_>>()
        );
        let dir = format!("report-{nonce}");
        std::fs::create_dir(&dir)?;
        let mut file = std::fs::File::create_new(format!("{dir}/argv"))?;
        for arg in std::env::args().skip(1) {
            file.write_all(arg.as_bytes())?;
            file.write_all(&[0])?;
        }
        file.sync_all()?;
        return Ok(ExitCode::from(code));
    }

    println!("Hello from rch test fixture!");
    println!("2 + 2 = {}", add(2, 2));
    Ok(ExitCode::SUCCESS)
}

/// Fresh jobs must receive a prepared empty directory, even when the
/// payload will leave it empty. The incremental control consumes a seed.
fn publication_probe(root: &std::path::Path, nonce: &str, case: &str) -> std::io::Result<()> {
    use std::fs;
    use std::io::Error;
    let reports = root.join("reports");
    let primary = reports.join("test.json");
    let nested = reports.join("nested/test.json");
    if case == "incremental" {
        if fs::read(&primary)? != br#"{"value":"first"}"#
            || fs::read(&nested)? != br#"{"value":"retained"}"#
        {
            return Err(Error::other("incremental job did not receive the seed"));
        }
        return Ok(());
    }
    if fs::read_dir(&reports)?.next().transpose()?.is_some() {
        return Err(Error::other("fresh result directory was not empty"));
    }
    eprintln!("rch-publication-empty {nonce}");
    match case {
        "both" => {
            fs::create_dir(reports.join("nested"))?;
            fs::File::create_new(primary)?.write_all(br#"{"value":"first"}"#)?;
            fs::File::create_new(nested)?.write_all(br#"{"value":"retained"}"#)?;
        }
        "one" => fs::File::create_new(primary)?.write_all(br#"{"value":"next"}"#)?,
        "empty" => {}
        "partial" => {
            fs::File::create_new(primary)?.write_all(br#"{"value":"next"}"#)?;
            let missing = root.join("unavailable");
            if fs::read_dir(&missing)?.next().transpose()?.is_some() {
                return Err(Error::other("second directory was not empty"));
            }
            fs::rename(missing, root.join(format!("held-{nonce}")))?;
        }
        _ => return Err(Error::other("unknown publication case")),
    }
    Ok(())
}
