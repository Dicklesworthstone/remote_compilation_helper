//! Native executable for installer tests. Compile once per test process, outside
//! the minimal PATH used by the installer. No test hooks in the deployed tools.

#![forbid(unsafe_code)]

#[cfg(test)]
pub fn executable() -> &'static [u8] {
    static BYTES: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    BYTES.get_or_init(|| {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("installer-probe");
        let report = rabs_protocol::release_authorization::build_info_for_args(
            "rabs-install",
            ["--rabs-build-info"],
        )
        .unwrap();
        let result = std::process::Command::new("rustc")
            .args(["--edition=2024", "-C", "strip=symbols"])
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/support/installer_probe.rs"
            ))
            .arg("-o")
            .arg(&path)
            .env("INSTALLER_FIXTURE_INFO", report)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        std::fs::read(path).unwrap()
    })
}

#[cfg(not(test))]
fn main() {
    let mut args = std::env::args();
    let path = args.next().unwrap();
    let name = path.rsplit('/').next().unwrap();
    let args: Vec<_> = args.collect();
    if args == ["--rabs-build-info"] {
        if name == "rabs-recover"
            && let Ok(report) = std::env::var("INSTALLER_FIXTURE_RECOVER_INFO")
        {
            println!("{report}");
            return;
        }
        println!(
            "{}",
            env!("INSTALLER_FIXTURE_INFO").replace("rabs-install", name)
        );
        return;
    }
    match name {
        "rabs-wrap" => assert!(args.len() == 2 && args[0].ends_with("/true") && args[1] == "-vV"),
        "rabsd" | "rabs-wkr" | "rabs-cargo-root" => assert_eq!(args, ["--version"]),
        _ => assert_eq!(args, ["--help"]),
    }
}
