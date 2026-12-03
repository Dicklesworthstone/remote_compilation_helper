//! Real native-wrapper fail-open conformance, without a synthetic compiler or
//! daemon reply. Run with `RABS_CANONICAL_TEST_WRAPPER=/absolute/rabs-wrap` and
//! `--ignored`. These checks need native C/C++ tools but no Linux namespace;
//! they do not claim an independently verified execution or a cache hit.
#![cfg(target_os = "linux")]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SERIAL: AtomicU32 = AtomicU32::new(0);

fn fixture(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "rabs-native-{name}-{}-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        SERIAL.fetch_add(1, Ordering::Relaxed),
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    fs::create_dir(root.join("include dir")).unwrap();
    fs::write(root.join("include dir/value.h"), b"#define VALUE 17\n").unwrap();
    eprintln!("retained native wrapper fixture: {}", root.display());
    root
}

fn wrapper() -> PathBuf {
    let binary = PathBuf::from(
        std::env::var_os("RABS_CANONICAL_TEST_WRAPPER")
            .expect("set RABS_CANONICAL_TEST_WRAPPER to the freshly built native rabs-wrap"),
    );
    assert!(binary.is_absolute());
    let metadata = fs::metadata(&binary).unwrap();
    assert!(metadata.is_file() && metadata.permissions().mode() & 0o111 != 0);
    binary
}

fn command(root: &Path, executable: &Path) -> Command {
    let mut command = Command::new(executable);
    command
        .current_dir(root)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .env("SOURCE_DATE_EPOCH", "1700000000")
        .env("RABS_SOCKET_PATH", root.join("absent-daemon.sock"))
        .env("RABS_BREAKER_FILE", root.join("private-breaker"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn compile_args(source: &OsStr, cxx: bool) -> Vec<OsString> {
    let mut args = [
        "-nostdinc",
        "-O0",
        "-g0",
        "-Wall",
        "-Wextra",
        "-fdiagnostics-color=never",
        "-I",
        "include dir",
        "-DOFFSET=3",
        "-c",
    ]
    .map(OsString::from)
    .to_vec();
    if cxx {
        args.push("-nostdinc++".into());
    }
    args.extend([source.to_os_string(), "-o".into(), "result.o".into()]);
    args
}

fn compare_output(stock: &Output, actual: &Output) {
    assert_eq!(
        stock.status,
        actual.status,
        "wrapper changed compiler termination; stock stderr:\n{}\nwrapper stderr:\n{}",
        String::from_utf8_lossy(&stock.stderr),
        String::from_utf8_lossy(&actual.stderr)
    );
    assert_eq!(
        stock.stdout, actual.stdout,
        "wrapper changed compiler stdout"
    );
    assert_eq!(
        stock.stderr, actual.stderr,
        "wrapper changed compiler stderr"
    );
}

fn run_pair(root: &Path, cxx: bool, args: &[OsString], label: &str) -> (Output, Vec<u8>) {
    let compiler = Path::new(if cxx { "/usr/bin/c++" } else { "/usr/bin/cc" });
    let destination = root.join("result.o");
    assert!(!destination.exists());
    let stock = command(root, compiler).args(args).output().unwrap();
    let stock_object = if destination.exists() {
        let bytes = fs::read(&destination).unwrap();
        fs::rename(&destination, root.join(format!("{label}-stock.o"))).unwrap();
        bytes
    } else {
        Vec::new()
    };
    let actual = command(root, &wrapper())
        .arg(if cxx { "--native-cxx" } else { "--native-cc" })
        .arg(compiler)
        .args(args)
        .output()
        .unwrap();
    compare_output(&stock, &actual);
    if stock_object.is_empty() {
        assert!(!destination.exists(), "wrapper invented a compiler output");
    } else {
        assert_eq!(stock_object, fs::read(&destination).unwrap());
        fs::rename(destination, root.join(format!("{label}-wrapped.o"))).unwrap();
    }
    (stock, stock_object)
}

#[test]
#[ignore = "requires real C/C++ compilers and a freshly built RABS_CANONICAL_TEST_WRAPPER; no namespace required"]
fn absent_daemon_native_wrappers_preserve_objects_stdout_warnings_and_failure() {
    for cxx in [false, true] {
        let root = fixture(if cxx { "cxx" } else { "cc" });
        let source = OsStr::new(if cxx {
            "translation unit.cpp"
        } else {
            "translation unit.c"
        });
        fs::write(
            root.join(source),
            b"#include \"value.h\"\n#warning RABS_NATIVE_WARNING\nint native_answer(void) { return VALUE + OFFSET; }\n",
        )
        .unwrap();
        let (success, object) = run_pair(&root, cxx, &compile_args(source, cxx), "warning");
        assert!(success.status.success());
        assert!(success.stdout.is_empty());
        assert!(String::from_utf8_lossy(&success.stderr).contains("RABS_NATIVE_WARNING"));
        assert!(object.starts_with(b"\x7fELF"));

        // A real preprocessor emits stdout. Its uncacheable mode must preserve
        // the original bytes, not lose them through a stderr-only hit path.
        let mut preprocess = vec![
            "-nostdinc".into(),
            "-E".into(),
            "-P".into(),
            "-I".into(),
            "include dir".into(),
            "-DOFFSET=3".into(),
            source.to_os_string(),
        ];
        if cxx {
            preprocess.push("-nostdinc++".into());
        }
        let (preprocessed, object) = run_pair(&root, cxx, &preprocess, "preprocess");
        assert!(preprocessed.status.success());
        assert!(String::from_utf8_lossy(&preprocessed.stdout).contains("17 + 3"));
        assert!(object.is_empty());

        fs::write(
            root.join(source),
            b"#include \"value.h\"\nint native_answer(void) { return ; broken syntax }\n",
        )
        .unwrap();
        let (failure, object) = run_pair(&root, cxx, &compile_args(source, cxx), "failure");
        assert!(!failure.status.success());
        assert!(!failure.stderr.is_empty());
        assert!(object.is_empty());
        assert!(!root.join("absent-daemon.sock").exists());
    }
}

#[test]
#[ignore = "requires real C/C++ compilers and a freshly built RABS_CANONICAL_TEST_WRAPPER; no namespace required"]
fn absent_daemon_native_wrappers_preserve_non_utf8_arguments_and_presence_macros() {
    for cxx in [false, true] {
        let root = fixture(if cxx { "raw-cxx" } else { "raw-cc" });
        let mut name = b"raw-\xff".to_vec();
        name.extend_from_slice(if cxx { b".cpp" } else { b".c" });
        let source = OsString::from_vec(name);
        fs::write(
            root.join(&source),
            b"#if __has_include(\"optional.h\")\n#include \"optional.h\"\n#else\n#define OPTIONAL 7\n#endif\nint native_answer(void) { return OPTIONAL; }\n",
        )
        .unwrap();
        let args = compile_args(&source, cxx);
        let (absent, before) = run_pair(&root, cxx, &args, "missing-header");
        assert!(absent.status.success());
        assert!(before.starts_with(b"\x7fELF"));
        fs::write(root.join("optional.h"), b"#define OPTIONAL 31\n").unwrap();
        let (present, after) = run_pair(&root, cxx, &args, "present-header");
        assert!(present.status.success());
        assert!(after.starts_with(b"\x7fELF"));
        assert_ne!(
            before, after,
            "the real compiler must observe the newly present header"
        );
    }
}
