//! RCH E2E Test Fixture - Hello World Binary
//!
//! This simple binary is used to test that remote compilation produces
//! the same output as local compilation.

use hello_world::add;
use std::io::Write;
use std::process::ExitCode;

fn main() -> std::io::Result<ExitCode> {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("--rch-probe") {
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
