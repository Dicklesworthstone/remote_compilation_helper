//! Integration tests for the hello_world fixture.
//!
//! These tests verify that the library functions work correctly
//! when tested as an external crate.

use hello_world::{add, factorial, multiply};

#[test]
fn publication_probe_distinguishes_prepared_empty_missing_and_incremental_roots() {
    use std::{fs, path::Path, process::Command};
    let nonce = "0123456789abcdef0123456789abcdef";
    let base = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(base).unwrap();
    let root = (0..)
        .map(|i| base.join(format!("publication-{}-{i}", std::process::id())))
        .find(|path| match fs::create_dir(path) {
            Ok(()) => true,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(error) => panic!("create private fixture: {error}"),
        })
        .unwrap();
    let run = |case: &str, success: bool| {
        let output = Command::new(env!("CARGO_BIN_EXE_hello_world"))
            .current_dir(&root)
            .args(["--rch-publication-probe", nonce, case])
            .output()
            .unwrap();
        let log = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code() == Some(17), success, "{case} {log}");
        assert_eq!(log.matches("rch-publication-start ").count(), 1);
        assert_eq!(log.contains("rch-publication-return "), success);
        assert_eq!(
            log.contains("rch-publication-empty "),
            success && case != "incremental"
        );
    };
    let reports = root.join("reports");
    run("empty", false);
    fs::create_dir(&reports).unwrap();
    run("empty", true);
    assert!(fs::read_dir(&reports).unwrap().next().is_none());
    run("both", true);
    run("empty", false);
    run("incremental", true);
    assert_eq!(
        fs::read(reports.join("nested/test.json")).unwrap(),
        br#"{"value":"retained"}"#
    );
    fs::rename(&reports, root.join("seed")).unwrap();
    fs::create_dir(&reports).unwrap();
    run("one", true);
    assert!(!reports.join("nested/test.json").exists());
    fs::rename(&reports, root.join("one")).unwrap();
    fs::create_dir(&reports).unwrap();
    fs::create_dir(root.join("unavailable")).unwrap();
    run("partial", true);
    assert!(!root.join("unavailable").exists());
    assert!(root.join(format!("held-{nonce}")).is_dir());
    assert_eq!(
        fs::read(reports.join("test.json")).unwrap(),
        br#"{"value":"next"}"#
    );

    // The original delivery pilot still creates its own directory exactly once.
    let pilot = || {
        Command::new(env!("CARGO_BIN_EXE_hello_world"))
            .current_dir(&root)
            .args(["--rch-probe", nonce, "17", "--result-digest", "literal"])
            .output()
            .unwrap()
    };
    assert_eq!(pilot().status.code(), Some(17));
    assert_ne!(pilot().status.code(), Some(17));
    assert_eq!(
        fs::read(root.join(format!("report-{nonce}/argv"))).unwrap(),
        format!("--rch-probe\0{nonce}\0{}\0--result-digest\0literal\0", 17).as_bytes()
    );
}

#[test]
fn test_add_from_integration() {
    assert_eq!(add(10, 20), 30);
    assert_eq!(add(-5, 5), 0);
    assert_eq!(add(0, 0), 0);
}

#[test]
fn test_multiply_from_integration() {
    assert_eq!(multiply(7, 8), 56);
    assert_eq!(multiply(-3, 4), -12);
}

#[test]
fn test_factorial_from_integration() {
    assert_eq!(factorial(0), 1);
    assert_eq!(factorial(6), 720);
    assert_eq!(factorial(12), 479001600);
}

#[test]
fn test_combined_operations() {
    // (2 + 3) * 4 = 20
    let sum = add(2, 3);
    let product = multiply(sum, 4);
    assert_eq!(product, 20);
}

#[test]
#[ignore]
fn test_integration_ignored_failure() {
    // This test intentionally fails when run with --ignored
    panic!("Integration test intentional failure");
}
