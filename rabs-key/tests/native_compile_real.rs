//! Real C/C++ conformance for the bounded native compilation key.
//!
//! Compilers execute against physical fixture paths. Only those owned prefixes
//! are translated for the pure canonical planner. This proves that real header,
//! argument and environment changes distinguish keys; it is not a claim that a
//! closed namespace executed or a cache row was published on this host.
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, UNIX_EPOCH};

use rabs_key::canonical::CanonicalEncoder;
use rabs_key::native_compile::source::literal_includes;
use rabs_key::native_compile::{
    DOMAIN_NATIVE_COMPILE_METADATA, DOMAIN_NATIVE_COMPILE_TOOLCHAIN, NativeCompileKey,
    NativeCompileLanguage, NativeCompilePlan, NativeCompileRequest, native_compile_key,
    plan_native_compile,
};
use rabs_key::typed_digest::compute;
use rabs_protocol::input_evidence::{
    ActionInputManifest, DirectoryEnumeration, INPUT_EVIDENCE_SCHEMA_VERSION, InputFileType,
    NegativeDependency, NegativeDependencySet, PositiveInput,
};
use rabs_protocol::raw_bytes::RawBytes;
use rabs_protocol::result_identity::{ObjectId, TypedDigest};

const CWD: &str = "/__rabs/workspace/native";
const OUTPUT: &str = "/__rabs/out/cargo/native/object.o";

struct Fixture {
    owner: tempfile::TempDir,
    source: PathBuf,
    compiler: PathBuf,
    clang: bool,
    language: NativeCompileLanguage,
    toolchain: TypedDigest,
    sequence: u32,
}

struct Compilation {
    key: NativeCompileKey,
    output: Output,
    object: Vec<u8>,
    object_path: PathBuf,
}

fn checked(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?} failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

impl Fixture {
    fn new(compiler: &Path, language: NativeCompileLanguage) -> Self {
        let owner = tempfile::tempdir().unwrap();
        let source = owner.path().join("source");
        fs::create_dir_all(source.join("late")).unwrap();
        fs::create_dir(owner.path().join("output")).unwrap();
        let clang = compiler
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("clang"));
        let compiler = fs::canonicalize(compiler).unwrap();
        let toolchain = compute(
            DOMAIN_NATIVE_COMPILE_TOOLCHAIN,
            &fs::read(&compiler).unwrap(),
        );
        Self {
            owner,
            source,
            compiler,
            clang,
            language,
            toolchain,
            sequence: 0,
        }
    }

    fn filename(&self) -> &'static str {
        match self.language {
            NativeCompileLanguage::C => "source.c",
            NativeCompileLanguage::Cxx => "source.cpp",
        }
    }

    fn write(&self, name: &str, contents: &str) {
        let path = self.source.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, contents).unwrap();
    }

    fn plan(&self, offset: i32, epoch: &str) -> NativeCompilePlan {
        let mut argv = vec![
            match (self.clang, self.language) {
                (true, NativeCompileLanguage::C) => "/__rabs/toolchain/bin/clang".into(),
                (true, NativeCompileLanguage::Cxx) => "/__rabs/toolchain/bin/clang++".into(),
                (false, NativeCompileLanguage::C) => "/__rabs/toolchain/bin/cc".into(),
                (false, NativeCompileLanguage::Cxx) => "/__rabs/toolchain/bin/c++".into(),
            },
            "-nostdinc".into(),
        ];
        if self.language == NativeCompileLanguage::Cxx {
            argv.push("-nostdinc++".into());
        }
        if self.clang {
            argv.extend(["--no-default-config".into(), "-fintegrated-as".into()]);
        }
        argv.extend(["-O2", "-g0", "-fno-ident", "-Wall", "-c"].map(str::to_owned));
        argv.extend([
            self.filename().into(),
            "-I".into(),
            "early".into(),
            "-I".into(),
            "late".into(),
            format!("-DOFFSET={offset}"),
            "-o".into(),
            OUTPUT.into(),
        ]);
        let env = [
            ("LC_ALL".into(), "C".into()),
            ("PATH".into(), "/__rabs/toolchain/bin".into()),
            ("SOURCE_DATE_EPOCH".into(), epoch.into()),
        ];
        plan_native_compile(NativeCompileRequest {
            argv: &argv,
            cwd: CWD,
            env: &env,
        })
        .unwrap()
    }

    fn key(&self, plan: &NativeCompilePlan) -> NativeCompileKey {
        let mut inputs = ActionInputManifest {
            schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
            ..ActionInputManifest::default()
        };
        let mut metadata = CanonicalEncoder::new();
        inventory(&self.source, CWD, &mut inputs, &mut metadata);
        let mut negatives = NegativeDependencySet {
            schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
            entries: vec![NegativeDependency::MissingPath {
                virtual_path: RawBytes::from(OUTPUT),
            }],
        };
        for root in &plan.include_roots {
            let relative = root.strip_prefix(CWD).unwrap().trim_start_matches('/');
            if !self.source.join(relative).exists() {
                negatives.entries.push(NegativeDependency::MissingPath {
                    virtual_path: RawBytes::from(root.as_str()),
                });
            }
        }
        native_compile_key(
            plan,
            &inputs,
            &negatives,
            &self.toolchain,
            &compute(
                "rabs.native-compile.test-host-runtime.v1",
                b"local conformance only",
            ),
            &compute(DOMAIN_NATIVE_COMPILE_METADATA, &metadata.finish()),
        )
        .unwrap()
    }

    fn compile(&mut self, offset: i32, epoch: &str) -> Compilation {
        let plan = self.plan(offset, epoch);
        let key = self.key(&plan);
        let destination = self.owner.path().join("output/object.o");
        assert!(
            !destination.exists(),
            "each compile starts with absent output"
        );
        let mut command = Command::new(&self.compiler);
        command
            .current_dir(&self.source)
            .env_clear()
            .env("LC_ALL", "C")
            .env("PATH", "/usr/bin:/bin")
            .env("SOURCE_DATE_EPOCH", epoch)
            .stdin(Stdio::null());
        for argument in &plan.argv[1..] {
            if argument == OUTPUT {
                command.arg(&destination);
            } else {
                command.arg(argument);
            }
        }
        let output = checked(&mut command);
        let object = fs::read(&destination).unwrap();
        assert!(
            object.starts_with(b"\x7fELF"),
            "the real compiler must emit an ELF object"
        );
        self.sequence += 1;
        let object_path = self
            .owner
            .path()
            .join(format!("retained-{}.o", self.sequence));
        fs::rename(destination, &object_path).unwrap();
        Compilation {
            key,
            output,
            object,
            object_path,
        }
    }

    fn assert_answer(&self, compilation: &Compilation, answer: i32) {
        let consumer = self
            .owner
            .path()
            .join(format!("consumer-{}.c", self.sequence));
        let executable = self
            .owner
            .path()
            .join(format!("consumer-{}", self.sequence));
        fs::write(
            &consumer,
            format!(
                "int native_answer(void); int main(void) {{ return native_answer() == {answer} ? 0 : 1; }}\n"
            ),
        )
        .unwrap();
        checked(
            Command::new("cc")
                .arg(consumer)
                .arg(&compilation.object_path)
                .arg("-o")
                .arg(&executable),
        );
        checked(&mut Command::new(executable));
    }
}

fn inventory(
    path: &Path,
    visible: &str,
    inputs: &mut ActionInputManifest,
    metadata: &mut CanonicalEncoder,
) {
    let observed = fs::symlink_metadata(path).unwrap();
    assert!(!observed.file_type().is_symlink());
    metadata
        .str(visible)
        .u32(observed.permissions().mode() & 0o777);
    if observed.is_file() {
        metadata.str("file");
        inputs.inputs.push(PositiveInput {
            virtual_path: RawBytes::from(visible),
            object: ObjectId(compute(
                "rabs.native-compile.test-input.v1",
                &fs::read(path).unwrap(),
            )),
            file_type: InputFileType::Regular,
            executable: observed.permissions().mode() & 0o111 != 0,
            symlink_resolution: Vec::new(),
        });
    } else {
        assert!(observed.is_dir());
        metadata.str("directory");
        let mut entries = fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        entries.sort();
        inputs.directory_enumerations.push(DirectoryEnumeration {
            virtual_path: RawBytes::from(visible),
            entries: entries
                .iter()
                .map(|entry| RawBytes::from(entry.as_str()))
                .collect(),
        });
        for name in entries {
            inventory(
                &path.join(&name),
                &format!("{visible}/{name}"),
                inputs,
                metadata,
            );
        }
    }
}

fn compilers() -> Vec<(PathBuf, NativeCompileLanguage)> {
    let mut selected = vec![
        (PathBuf::from("/usr/bin/cc"), NativeCompileLanguage::C),
        (PathBuf::from("/usr/bin/c++"), NativeCompileLanguage::Cxx),
    ];
    // Run both compiler families when installed, without making an absent
    // optional Clang installation look like a successful Clang proof.
    for (path, language) in [
        ("/usr/bin/clang", NativeCompileLanguage::C),
        ("/usr/bin/clang++", NativeCompileLanguage::Cxx),
    ] {
        if Path::new(path).is_file() {
            selected.push((PathBuf::from(path), language));
        }
    }
    for (variable, language) in [
        ("RABS_NATIVE_TEST_CLANG", NativeCompileLanguage::C),
        ("RABS_NATIVE_TEST_CLANGXX", NativeCompileLanguage::Cxx),
    ] {
        if let Some(path) = std::env::var_os(variable) {
            let path = PathBuf::from(path);
            assert!(
                path.is_absolute() && path.is_file(),
                "{variable} must name a real absolute compiler"
            );
            selected.push((path, language));
        }
    }
    selected
}

#[test]
fn real_c_and_cxx_header_macro_and_new_precedence_inputs_change_keys_and_objects() {
    for (compiler, language) in compilers() {
        let mut fixture = Fixture::new(&compiler, language);
        // There is deliberately no macro include guard: the second include
        // would redefine this struct unless the real compiler honors once.
        let header_source = |value| {
            format!(
                "#pragma once\n#define VALUE {value}\nstruct NativeHeaderValue {{ int value; }};\ntypedef struct NativeHeaderValue NativeHeaderValue;\n"
            )
        };
        fixture.write("late/value.h", &header_source(17));
        fixture.write(
            fixture.filename(),
            match language {
                NativeCompileLanguage::C => {
                    "#include <value.h>\n#include <value.h>\nint native_answer(void) { NativeHeaderValue chosen = { VALUE + OFFSET }; return chosen.value; }\n"
                }
                NativeCompileLanguage::Cxx => {
                    "#include <value.h>\n#include <value.h>\ntemplate<int N> struct NativeValue { static constexpr int value = N; };\nextern \"C\" int native_answer(void) { NativeHeaderValue chosen = { NativeValue<VALUE + OFFSET>::value }; return chosen.value; }\n"
                }
            },
        );
        let first = fixture.compile(2, "1700000000");
        fixture.assert_answer(&first, 19);
        let repeated = fixture.compile(2, "1700000000");
        assert_eq!(first.key.action_key, repeated.key.action_key);
        assert_eq!(first.object, repeated.object);
        assert_eq!(first.output.stdout, repeated.output.stdout);
        assert_eq!(first.output.stderr, repeated.output.stderr);

        let defined = fixture.compile(3, "1700000000");
        assert_ne!(defined.key.action_key, first.key.action_key);
        assert_ne!(defined.object, first.object);
        fixture.assert_answer(&defined, 20);

        fixture.write("late/value.h", &header_source(31));
        let header = fixture.compile(2, "1700000000");
        assert_ne!(header.key.action_key, first.key.action_key);
        assert_ne!(header.object, first.object);
        fixture.assert_answer(&header, 33);

        // Earlier -I root was absent, then exists but is empty, then gains a
        // header. All states belong to the key even though the first two
        // produce the same object. A previous depfile alone cannot prove this.
        fs::create_dir(fixture.source.join("early")).unwrap();
        let empty_root = fixture.compile(2, "1700000000");
        assert_ne!(empty_root.key.action_key, header.key.action_key);
        assert_eq!(empty_root.object, header.object);
        fixture.write("early/value.h", &header_source(43));
        let preferred = fixture.compile(2, "1700000000");
        assert_ne!(preferred.key.action_key, empty_root.key.action_key);
        assert_ne!(preferred.object, empty_root.object);
        fixture.assert_answer(&preferred, 45);
    }
}

#[test]
fn real_c_and_cxx_continued_headers_and_escaped_literals_keep_the_raw_input_closure() {
    for (compiler, language) in compilers() {
        let mut fixture = Fixture::new(&compiler, language);
        let header = r#"#pragma once
# /* This comment crosses a physical line
without ending the directive. */ inc\
lude "le\
af.h"
#define SUM(left, right) \
    ((left) + \
     (right))
"#;
        let linkage = match language {
            NativeCompileLanguage::C => "",
            NativeCompileLanguage::Cxx => "extern \"C\" ",
        };
        let source = format!(
            r#"#inc\
lude <val\
ue.h>
// This absent header remains inside the continued comment \
#include "must-not-be-looked-up.h"
{linkage}int native_answer(void) {{
    const char escaped[] = "\"\\\n\101\x42\?";
    return SUM(VALUE, OFFSET)
        + (escaped[0] == '"' && escaped[1] == '\\' && escaped[2] == '\n'
           && escaped[3] == 'A' && escaped[4] == 'B' && escaped[5] == '?'
           && escaped[6] == '\0');
}}
"#
        );
        assert_eq!(
            literal_includes(source.as_bytes()).unwrap(),
            vec!["value.h"],
            "the continued line comment must suppress its apparent include"
        );
        assert_eq!(literal_includes(header.as_bytes()).unwrap(), vec!["leaf.h"]);
        fixture.write("late/value.h", header);
        fixture.write("late/leaf.h", "#define VALUE 17\n");
        fixture.write(fixture.filename(), &source);
        let first = fixture.compile(2, "1700000000");
        fixture.assert_answer(&first, 20);
        let repeated = fixture.compile(2, "1700000000");
        assert_eq!(first.key.action_key, repeated.key.action_key);
        assert_eq!(first.object, repeated.object);
        assert_eq!(first.output.stdout, repeated.output.stdout);
        assert_eq!(first.output.stderr, repeated.output.stderr);

        // The scanner's phase-2 view is for admission alone. Equivalent
        // logical source still has different captured raw bytes and a new key.
        let crlf = source.replace('\n', "\r\n");
        assert_eq!(literal_includes(crlf.as_bytes()).unwrap(), vec!["value.h"]);
        fixture.write(fixture.filename(), &crlf);
        let new_endings = fixture.compile(2, "1700000000");
        assert_ne!(first.key.action_key, new_endings.key.action_key);
        assert_eq!(first.object, new_endings.object);
        fixture.assert_answer(&new_endings, 20);

        let octal = crlf.replace("\\x42", "\\102");
        assert_ne!(octal, crlf);
        assert_eq!(literal_includes(octal.as_bytes()).unwrap(), vec!["value.h"]);
        fixture.write(fixture.filename(), &octal);
        let new_spelling = fixture.compile(2, "1700000000");
        assert_ne!(new_endings.key.action_key, new_spelling.key.action_key);
        assert_eq!(new_endings.object, new_spelling.object);
        fixture.assert_answer(&new_spelling, 20);

        // The split directive and include spelling must still discover the
        // transitive header that really controls the compiled function.
        fixture.write("late/leaf.h", "#define VALUE 31\n");
        let header_edit = fixture.compile(2, "1700000000");
        assert_ne!(new_spelling.key.action_key, header_edit.key.action_key);
        assert_ne!(new_spelling.object, header_edit.object);
        fixture.assert_answer(&header_edit, 34);
    }
}

#[test]
fn real_c_and_cxx_date_macros_follow_source_date_epoch_not_source_mtime() {
    for (compiler, language) in compilers() {
        let mut fixture = Fixture::new(&compiler, language);
        fixture.write(
            fixture.filename(),
            "const char *native_date = __DATE__;\nconst char *native_time = __TIME__;\n",
        );
        let source = fs::File::open(fixture.source.join(fixture.filename())).unwrap();
        source
            .set_modified(UNIX_EPOCH + Duration::new(1000, 123_456_789))
            .unwrap();
        let first = fixture.compile(0, "1700000000");
        source
            .set_modified(UNIX_EPOCH + Duration::new(2000, 987_654_321))
            .unwrap();
        let retimed = fixture.compile(0, "1700000000");
        assert_eq!(first.object, retimed.object);
        assert_eq!(first.key.action_key, retimed.key.action_key);
        assert!(
            first
                .object
                .windows(11)
                .any(|bytes| bytes == b"Nov 14 2023")
        );
        assert!(first.object.windows(8).any(|bytes| bytes == b"22:13:20"));
        let changed_epoch = fixture.compile(0, "1700086401");
        assert_ne!(changed_epoch.key.action_key, first.key.action_key);
        assert_ne!(changed_epoch.object, first.object);
        assert!(
            changed_epoch
                .object
                .windows(11)
                .any(|bytes| bytes == b"Nov 15 2023")
        );
        assert!(
            changed_epoch
                .object
                .windows(8)
                .any(|bytes| bytes == b"22:13:21")
        );
    }
}

#[test]
#[ignore = "requires an actual Clang driver selected with RABS_NATIVE_TEST_CLANG; no namespace required"]
fn real_clang_default_configuration_appearance_is_disabled_by_the_admitted_flag() {
    let compiler = PathBuf::from(
        std::env::var_os("RABS_NATIVE_TEST_CLANG").expect("select a real Clang compiler"),
    );
    assert!(compiler.is_absolute() && compiler.is_file());
    let owner = tempfile::tempdir().unwrap();
    let user_config = owner.path().join("user-config");
    let system_config = owner.path().join("system-config");
    fs::create_dir(&user_config).unwrap();
    fs::create_dir(&system_config).unwrap();
    fs::write(
        owner.path().join("source.c"),
        b"#ifndef CONFIG_VALUE\n#define CONFIG_VALUE 7\n#endif\nint native_answer(void) { return CONFIG_VALUE; }\n",
    )
    .unwrap();
    let compile = |disabled: bool, label: &str| {
        let mut command = Command::new(&compiler);
        command
            .current_dir(owner.path())
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .env("SOURCE_DATE_EPOCH", "1700000000")
            .stdin(Stdio::null())
            // These test-only search overrides isolate the actual driver's
            // implicit-config mechanism from the host's package defaults.
            // The production planner does not admit either override.
            .arg(format!("--config-user-dir={}", user_config.display()))
            .arg(format!("--config-system-dir={}", system_config.display()));
        if disabled {
            command.arg("--no-default-config");
        }
        let output = checked(command.args([
            "-nostdinc",
            "-fintegrated-as",
            "-g0",
            "-c",
            "source.c",
            "-o",
            "object.o",
        ]));
        assert!(output.stdout.is_empty() && output.stderr.is_empty());
        let path = owner.path().join("object.o");
        let bytes = fs::read(&path).unwrap();
        fs::rename(path, owner.path().join(format!("{label}.o"))).unwrap();
        bytes
    };
    let disabled_before = compile(true, "disabled-before");
    let implicit_before = compile(false, "implicit-before");
    assert_eq!(disabled_before, implicit_before);
    fs::write(user_config.join("clang.cfg"), b"-DCONFIG_VALUE=31\n").unwrap();
    let implicit_after = compile(false, "implicit-after");
    assert_ne!(
        implicit_before, implicit_after,
        "a newly present driver config must change the actual unguarded compilation"
    );
    let disabled_after = compile(true, "disabled-after");
    assert_eq!(
        disabled_before, disabled_after,
        "the admitted flag must make implicit config appearance unobservable"
    );
}
