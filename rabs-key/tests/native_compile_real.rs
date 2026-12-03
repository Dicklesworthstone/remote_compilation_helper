//! Real C/C++ conformance for the bounded native compilation key.
//!
//! Compilers execute against physical fixture paths. Only those owned prefixes
//! are translated for the pure canonical planner. This proves that real header,
//! argument and environment changes distinguish keys; it is not a claim that a
//! closed namespace executed or a cache row was published on this host.
#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, UNIX_EPOCH};

use rabs_key::native_compile::source::literal_includes;
use rabs_key::native_compile::{
    DOMAIN_NATIVE_COMPILE_TOOLCHAIN, NativeCompileInputMetadata, NativeCompileKey,
    NativeCompileLanguage, NativeCompilePlan, NativeCompileRefusal, NativeCompileRequest,
    native_compile_key, plan_native_compile,
};
use rabs_key::typed_digest::compute;
use rabs_protocol::input_evidence::{
    ActionInputManifest, DirectoryEnumeration, INPUT_EVIDENCE_SCHEMA_VERSION, InputFileType,
    NegativeDependency, NegativeDependencySet, PositiveInput,
};
use rabs_protocol::raw_bytes::RawBytes;
use rabs_protocol::result_identity::{ObjectId, TypedDigest};

const CWD: &str = "/__rabs/workspace/native";
const OUTPUT_DIR: &str = "/__rabs/out/cargo/native";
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

    fn plan_with_headers(&self, arguments: &[&str]) -> NativeCompilePlan {
        let mut plan = self.plan(2, "1700000000");
        plan.argv
            .splice(1..1, arguments.iter().map(|value| (*value).to_owned()));
        plan_native_compile(NativeCompileRequest {
            argv: &plan.argv,
            cwd: &plan.cwd,
            env: &plan.env,
        })
        .unwrap()
    }

    fn physical(&self, visible: &str) -> PathBuf {
        for (prefix, backing) in [
            (CWD, self.source.clone()),
            (OUTPUT_DIR, self.owner.path().join("output")),
        ] {
            if let Ok(relative) = Path::new(visible).strip_prefix(prefix) {
                return backing.join(relative);
            }
        }
        panic!("fixture cannot translate unowned path {visible}");
    }

    fn key(&self, plan: &NativeCompilePlan) -> Result<NativeCompileKey, NativeCompileRefusal> {
        let mut inputs = ActionInputManifest {
            schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
            ..ActionInputManifest::default()
        };
        let mut metadata = Vec::new();
        let mut negatives = NegativeDependencySet {
            schema_version: INPUT_EVIDENCE_SCHEMA_VERSION,
            entries: vec![NegativeDependency::MissingPath {
                virtual_path: RawBytes::from(OUTPUT),
            }],
        };
        let mut captured = Vec::<PathBuf>::new();
        for root in &plan.include_roots {
            let physical = self.physical(root);
            match fs::symlink_metadata(&physical) {
                Ok(_) => {
                    if !captured
                        .iter()
                        .any(|parent| Path::new(root).starts_with(parent))
                    {
                        inventory(&physical, root, &mut inputs, &mut metadata);
                        captured.push(PathBuf::from(root));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    negatives.entries.push(NegativeDependency::MissingPath {
                        virtual_path: RawBytes::from(root.as_str()),
                    });
                }
                Err(error) => panic!("inspect fixture input {root}: {error}"),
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
            &metadata,
        )
    }

    fn plan_with_flags(&self, flags: &[&str]) -> NativeCompilePlan {
        let mut base = self.plan(2, "1700000000");
        base.argv
            .extend(flags.iter().map(|flag| (*flag).to_owned()));
        plan_native_compile(NativeCompileRequest {
            argv: &base.argv,
            cwd: CWD,
            env: &base.env,
        })
        .unwrap()
    }

    fn compile(&mut self, offset: i32, epoch: &str) -> Compilation {
        let plan = self.plan(offset, epoch);
        self.compile_plan(&plan)
    }

    fn compiler_command(&self, plan: &NativeCompilePlan) -> Command {
        let mut command = Command::new(&self.compiler);
        command
            .current_dir(&self.source)
            .env_clear()
            .envs(plan.env.iter().filter(|(name, _)| name != "PATH").cloned())
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::null());
        for argument in &plan.argv[1..] {
            if Path::new(argument).starts_with(CWD) || Path::new(argument).starts_with(OUTPUT_DIR) {
                command.arg(self.physical(argument));
            } else {
                command.arg(argument);
            }
        }
        command
    }

    fn compile_plan(&mut self, plan: &NativeCompilePlan) -> Compilation {
        let key = self.key(plan).unwrap();
        let destination = self.physical(OUTPUT);
        assert!(
            !destination.exists(),
            "each compile starts with absent output"
        );
        let mut expected_paths = fixture_paths(self.owner.path());
        expected_paths.insert(destination.clone());
        let output = checked(&mut self.compiler_command(plan));
        assert_eq!(
            fixture_paths(self.owner.path()),
            expected_paths,
            "the admitted compiler invocation must create exactly its declared object"
        );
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
    metadata: &mut Vec<NativeCompileInputMetadata>,
) {
    let observed = fs::symlink_metadata(path).unwrap();
    assert!(!observed.file_type().is_symlink());
    metadata.push(NativeCompileInputMetadata {
        virtual_path: visible.into(),
        directory: observed.is_dir(),
        mode: observed.mode() & 0o777,
        modified_seconds: observed.mtime(),
        modified_nanoseconds: observed.mtime_nsec().try_into().unwrap(),
    });
    if observed.is_file() {
        inputs.inputs.push(PositiveInput {
            virtual_path: RawBytes::from(visible),
            object: ObjectId(compute(
                "rabs.native-compile.test-input.v1",
                &fs::read(path).unwrap(),
            )),
            file_type: InputFileType::Regular,
            executable: observed.mode() & 0o111 != 0,
            symlink_resolution: Vec::new(),
        });
    } else {
        assert!(observed.is_dir());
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

fn fixture_paths(root: &Path) -> BTreeSet<PathBuf> {
    let mut paths = BTreeSet::new();
    let mut directories = vec![root.to_owned()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(directory).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            assert!(paths.insert(path.clone()));
            if entry.file_type().unwrap().is_dir() {
                directories.push(path);
            }
        }
    }
    paths
}

fn debug_sections(compilation: &Compilation) -> BTreeSet<String> {
    let output = checked(
        Command::new("readelf")
            .args(["--wide", "--sections"])
            .arg(&compilation.object_path),
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .filter(|field| field.starts_with(".debug_"))
        .map(str::to_owned)
        .collect()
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
fn real_c_and_cxx_bounded_debug_flags_emit_repeatable_single_objects() {
    for (compiler, language) in compilers() {
        let mut fixture = Fixture::new(&compiler, language);
        fixture.write(
            "late/value.h",
            "#pragma once\nstatic inline int header_answer(void) { return 17; }\n",
        );
        let linkage = match language {
            NativeCompileLanguage::C => "",
            NativeCompileLanguage::Cxx => "extern \"C\" ",
        };
        fixture.write(
            fixture.filename(),
            &format!(
                "#include <value.h>\n{linkage}int native_answer(void) {{ return header_answer() + OFFSET; }}\n"
            ),
        );
        let mut cases: Vec<(&[&str], bool)> = vec![
            (&["-g"], true),
            (&["-g1"], true),
            (&["-g2"], true),
            (&["-g3"], true),
            (&["-ggdb"], true),
            (&["-ggdb1"], true),
            (&["-ggdb2"], true),
            (&["-ggdb3"], true),
            (&["-gdwarf-2"], true),
            (&["-gdwarf-3"], true),
            (&["-gdwarf-4"], true),
            (&["-gdwarf-5"], true),
            (&["-g0"], false),
            (&["-ggdb0"], false),
            (&["-g0", "-g"], true),
            (&["-g", "-g0"], false),
            (&["-ggdb0", "-ggdb3"], true),
            (&["-ggdb3", "-ggdb0"], false),
            (&["-g0", "-gdwarf-4"], true),
            (&["-gdwarf-5", "-g0"], false),
        ];
        if fixture.clang {
            cases.extend([
                (&["-gline-tables-only"][..], true),
                (&["-gline-directives-only"][..], true),
                (&["-gline-tables-only", "-g0"][..], false),
            ]);
            if cfg!(target_arch = "x86_64") {
                cases.push((
                    &[
                        "-O0",
                        "-ffunction-sections",
                        "-fdata-sections",
                        "-fPIC",
                        "-gdwarf-4",
                        "-fno-omit-frame-pointer",
                        "-mno-omit-leaf-frame-pointer",
                        "-m64",
                        "--target=x86_64-unknown-linux-gnu",
                        "-Wall",
                        "-Wextra",
                    ],
                    true,
                ));
            }
        }
        let mut distinct_keys = Vec::new();
        for (flags, debug_expected) in cases {
            let plan = fixture.plan_with_flags(flags);
            assert_eq!(plan.debug_info, debug_expected, "{flags:?}");
            let first = fixture.compile_plan(&plan);
            let sections = debug_sections(&first);
            assert_eq!(
                !sections.is_empty(),
                debug_expected,
                "{flags:?}: {sections:?}"
            );
            if debug_expected {
                assert!(sections.contains(".debug_line"), "{flags:?}: {sections:?}");
            }
            assert!(
                !distinct_keys.contains(&first.key.action_key),
                "different debug flags or their order aliased: {flags:?}"
            );
            distinct_keys.push(first.key.action_key.clone());
            let repeated = fixture.compile_plan(&plan);
            assert_eq!(first.key.action_key, repeated.key.action_key, "{flags:?}");
            assert_eq!(first.object, repeated.object, "{flags:?}");
            assert_eq!(first.output.stdout, repeated.output.stdout, "{flags:?}");
            assert_eq!(first.output.stderr, repeated.output.stderr, "{flags:?}");
            fixture.assert_answer(&first, 19);
        }
        for unsupported in [
            "-gsplit-dwarf",
            "-gsplit-dwarf=single",
            "-gmodules",
            "-gembed-source",
            "-gcodeview",
            "-ftest-coverage",
        ] {
            let mut base = fixture.plan(2, "1700000000");
            base.argv.push(unsupported.into());
            assert!(
                plan_native_compile(NativeCompileRequest {
                    argv: &base.argv,
                    cwd: CWD,
                    env: &base.env,
                })
                .is_err(),
                "admitted unsupported debug/side-output control {unsupported}"
            );
        }
    }
}

#[test]
fn real_c_and_cxx_debug_metadata_binds_file_mtimes_and_final_disable_is_neutral() {
    for (compiler, language) in compilers() {
        let mut fixture = Fixture::new(&compiler, language);
        let header = "#pragma once\nstatic inline int header_answer(void) { return 17; }\n";
        fixture.write("late/value.h", header);
        let linkage = match language {
            NativeCompileLanguage::C => "",
            NativeCompileLanguage::Cxx => "extern \"C\" ",
        };
        let source = format!(
            "#include <value.h>\n{linkage}int native_answer(void) {{ return header_answer() + OFFSET; }}\n"
        );
        fixture.write(fixture.filename(), &source);
        let source_path = fixture.source.join(fixture.filename());
        let header_path = fixture.source.join("late/value.h");
        for path in [&source_path, &header_path] {
            fs::File::open(path)
                .unwrap()
                .set_modified(UNIX_EPOCH + Duration::new(1000, 123_456_789))
                .unwrap();
        }
        let plan = fixture.plan_with_flags(&["-gdwarf-4", "-g3"]);
        assert!(plan.debug_info);
        let first = fixture.compile_plan(&plan);
        assert!(debug_sections(&first).contains(".debug_line"));
        fixture.assert_answer(&first, 19);

        fs::File::open(&source_path)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::new(2000, 123_456_789))
            .unwrap();
        assert_eq!(fs::metadata(&source_path).unwrap().mtime(), 2000);
        assert_eq!(fs::read(&source_path).unwrap(), source.as_bytes());
        let source_time = fixture.compile_plan(&plan);
        assert_ne!(first.key.action_key, source_time.key.action_key);

        // Nanoseconds are part of the captured file fact even when compiler
        // versions normalize DWARF timestamps and emit the same object bytes.
        let header_time = UNIX_EPOCH + Duration::new(1000, 987_654_321);
        fs::File::open(&header_path)
            .unwrap()
            .set_modified(header_time)
            .unwrap();
        assert_eq!(fs::metadata(&header_path).unwrap().mtime(), 1000);
        assert_eq!(
            fs::metadata(&header_path).unwrap().mtime_nsec(),
            987_654_321
        );
        assert_eq!(fs::read(&header_path).unwrap(), header.as_bytes());
        let header_time_change = fixture.compile_plan(&plan);
        assert_ne!(
            source_time.key.action_key,
            header_time_change.key.action_key
        );
        let repeated = fixture.compile_plan(&plan);
        assert_eq!(header_time_change.key.action_key, repeated.key.action_key);
        assert_eq!(header_time_change.object, repeated.object);
        assert_eq!(header_time_change.output.stdout, repeated.output.stdout);
        assert_eq!(header_time_change.output.stderr, repeated.output.stderr);
        fixture.assert_answer(&repeated, 19);

        fixture.write("late/value.h", &header.replace("17", "31"));
        fs::File::open(&header_path)
            .unwrap()
            .set_modified(header_time)
            .unwrap();
        let changed_header = fixture.compile_plan(&plan);
        assert_ne!(repeated.key.action_key, changed_header.key.action_key);
        assert_ne!(repeated.object, changed_header.object);
        fixture.assert_answer(&changed_header, 33);

        for (index, flags) in [["-gdwarf-5", "-g0"], ["-ggdb3", "-ggdb0"]]
            .into_iter()
            .enumerate()
        {
            let disabled = fixture.plan_with_flags(&flags);
            assert!(!disabled.debug_info);
            let before_touch = fixture.compile_plan(&disabled);
            assert!(debug_sections(&before_touch).is_empty());
            for path in [&source_path, &header_path] {
                fs::File::open(path)
                    .unwrap()
                    .set_modified(UNIX_EPOCH + Duration::new(3000 + index as u64, 111_222_333))
                    .unwrap();
            }
            let after_touch = fixture.compile_plan(&disabled);
            assert_eq!(before_touch.key.action_key, after_touch.key.action_key);
            assert_eq!(before_touch.object, after_touch.object);
            assert_eq!(before_touch.output.stdout, after_touch.output.stdout);
            assert_eq!(before_touch.output.stderr, after_touch.output.stderr);
            fixture.assert_answer(&after_touch, 33);
        }
    }
}

#[test]
fn real_debug_pwd_alias_appearance_changes_objects_and_is_refused() {
    for (compiler, language) in compilers() {
        let fixture = Fixture::new(&compiler, language);
        fixture.write(
            fixture.filename(),
            "int native_value(int value) { return value + 1; }\n",
        );
        let plan = fixture.plan_with_flags(&["-g"]);
        let alias = fixture.owner.path().join("cwd-alias");
        let mut env = plan.env.clone();
        env.push(("PWD".into(), alias.to_str().unwrap().into()));
        assert!(
            plan_native_compile(NativeCompileRequest {
                argv: &plan.argv,
                cwd: CWD,
                env: &env,
            })
            .is_err()
        );
        let destination = fixture.owner.path().join("output/object.o");
        let compile_without_admission = |retained: &str| {
            let mut command = Command::new(&fixture.compiler);
            command
                .current_dir(&fixture.source)
                .env_clear()
                .envs(env.iter().filter(|(name, _)| name != "PATH").cloned())
                .env("PATH", "/usr/bin:/bin")
                .stdin(Stdio::null());
            assert!(!destination.exists());
            for argument in &plan.argv[1..] {
                if argument == OUTPUT {
                    command.arg(&destination);
                } else {
                    command.arg(argument);
                }
            }
            checked(&mut command);
            let object = fs::read(&destination).unwrap();
            assert!(object.starts_with(b"\x7fELF"));
            fs::rename(&destination, fixture.owner.path().join(retained)).unwrap();
            object
        };
        // The invocation/environment and all captured source inputs stay
        // unchanged. The compiler starts trusting PWD only after the alias
        // resolves to its physical cwd, changing the recorded DWARF directory.
        let absent = compile_without_admission("pwd-absent.o");
        std::os::unix::fs::symlink(&fixture.source, &alias).unwrap();
        let appeared = compile_without_admission("pwd-appeared.o");
        assert_ne!(absent, appeared);
    }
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
fn real_c_and_cxx_forced_macro_and_include_order_remain_exact_inputs() {
    for (compiler, language) in compilers() {
        let mut fixture = Fixture::new(&compiler, language);
        fixture.write(
            "macros.h",
            "#define MACRO_VALUE 10\n#include \"macro_leaf.h\"\nstruct DiscardedDeclaration { int unused; };\n",
        );
        fixture.write("macro_leaf.h", "#define MACRO_LEAF 3\n");
        fixture.write("include_leaf.h", "#define INCLUDE_LEAF 5\n");
        let config = |selected| {
            format!(
                "#if MACRO_VALUE != 10\n#error macro inputs must run before included declarations\n#endif\n#include \"include_leaf.h\"\n#undef SELECTED\n#define SELECTED {selected}\n"
            )
        };
        fixture.write("config.h", &config(7));
        fixture.write("override.h", "#undef SELECTED\n#define SELECTED 13\n");
        let linkage = match language {
            NativeCompileLanguage::C => "",
            NativeCompileLanguage::Cxx => "extern \"C\" ",
        };
        fixture.write(
            fixture.filename(),
            &format!(
                "struct DiscardedDeclaration {{ int ordinary; }};\n{linkage}int native_answer(void) {{ return MACRO_VALUE + MACRO_LEAF + INCLUDE_LEAF + SELECTED + OFFSET; }}\n"
            ),
        );

        // -imacros executes before all -include operands even when it follows
        // them in argv. Its declaration output must be discarded, or the real
        // compiler rejects the repeated struct in the primary source.
        let original = fixture.plan_with_headers(&[
            "-include",
            "config.h",
            "-include",
            "override.h",
            "-imacros",
            "macros.h",
        ]);
        assert_eq!(
            original.forced_headers,
            vec![
                format!("{CWD}/config.h"),
                format!("{CWD}/override.h"),
                format!("{CWD}/macros.h"),
            ]
        );
        let first = fixture.compile_plan(&original);
        fixture.assert_answer(&first, 33);

        let macros_first = fixture.plan_with_headers(&[
            "-imacros",
            "macros.h",
            "-include",
            "config.h",
            "-include",
            "override.h",
        ]);
        let equivalent = fixture.compile_plan(&macros_first);
        assert_ne!(first.key.action_key, equivalent.key.action_key);
        assert_eq!(first.object, equivalent.object);
        assert_eq!(first.output.stdout, equivalent.output.stdout);
        assert_eq!(first.output.stderr, equivalent.output.stderr);
        fixture.assert_answer(&equivalent, 33);

        // -include order itself is significant and must never be rebuilt
        // from the sorted set of captured parent directories.
        let reversed = fixture.plan_with_headers(&[
            "-imacros",
            "macros.h",
            "-include",
            "override.h",
            "-include",
            "config.h",
        ]);
        let reordered = fixture.compile_plan(&reversed);
        assert_ne!(equivalent.key.action_key, reordered.key.action_key);
        assert_ne!(equivalent.object, reordered.object);
        fixture.assert_answer(&reordered, 27);

        fixture.write("macro_leaf.h", "#define MACRO_LEAF 4\n");
        let macro_edit = fixture.compile_plan(&reversed);
        assert_ne!(reordered.key.action_key, macro_edit.key.action_key);
        assert_ne!(reordered.object, macro_edit.object);
        fixture.assert_answer(&macro_edit, 28);

        fixture.write("include_leaf.h", "#define INCLUDE_LEAF 9\n");
        let nested_edit = fixture.compile_plan(&reversed);
        assert_ne!(macro_edit.key.action_key, nested_edit.key.action_key);
        assert_ne!(macro_edit.object, nested_edit.object);
        fixture.assert_answer(&nested_edit, 32);

        fixture.write("config.h", &config(11));
        let config_edit = fixture.compile_plan(&reversed);
        assert_ne!(nested_edit.key.action_key, config_edit.key.action_key);
        assert_ne!(nested_edit.object, config_edit.object);
        fixture.assert_answer(&config_edit, 36);
    }
}

#[test]
fn real_c_and_cxx_forced_generated_header_trees_participate_in_keys() {
    const GENERATED: &str = "/__rabs/out/cargo/native/generated/config.h";
    for (compiler, language) in compilers() {
        let mut fixture = Fixture::new(&compiler, language);
        let header = fixture.physical(GENERATED);
        let nested = header.parent().unwrap().join("nested.h");
        fs::create_dir_all(header.parent().unwrap()).unwrap();
        fs::write(&header, b"#include \"nested.h\"\n").unwrap();
        fs::write(&nested, b"#define GENERATED_VALUE 13\n").unwrap();
        let linkage = match language {
            NativeCompileLanguage::C => "",
            NativeCompileLanguage::Cxx => "extern \"C\" ",
        };
        fixture.write(
            fixture.filename(),
            &format!("{linkage}int native_answer(void) {{ return GENERATED_VALUE + OFFSET; }}\n"),
        );
        let plan = fixture.plan_with_headers(&["-include", GENERATED]);
        assert_eq!(plan.forced_headers, vec![GENERATED.to_owned()]);
        assert!(
            plan.include_roots
                .contains(&format!("{OUTPUT_DIR}/generated"))
        );
        let first = fixture.compile_plan(&plan);
        fixture.assert_answer(&first, 15);

        fs::write(&nested, b"#define GENERATED_VALUE 29\n").unwrap();
        let nested_edit = fixture.compile_plan(&plan);
        assert_ne!(first.key.action_key, nested_edit.key.action_key);
        assert_ne!(first.object, nested_edit.object);
        fixture.assert_answer(&nested_edit, 31);

        fs::write(
            &header,
            b"#include \"nested.h\"\n#undef GENERATED_VALUE\n#define GENERATED_VALUE 41\n",
        )
        .unwrap();
        let generated_edit = fixture.compile_plan(&plan);
        assert_ne!(nested_edit.key.action_key, generated_edit.key.action_key);
        assert_ne!(nested_edit.object, generated_edit.object);
        fixture.assert_answer(&generated_edit, 43);
    }
}

#[test]
fn real_forced_header_search_falls_back_when_the_exact_cwd_operand_is_absent() {
    for (compiler, language) in compilers() {
        let mut fixture = Fixture::new(&compiler, language);
        fixture.write("late/search-only.h", "#define SEARCHED_VALUE 41\n");
        let linkage = match language {
            NativeCompileLanguage::C => "",
            NativeCompileLanguage::Cxx => "extern \"C\" ",
        };
        fixture.write(
            fixture.filename(),
            &format!("{linkage}int native_answer(void) {{ return SEARCHED_VALUE + OFFSET; }}\n"),
        );
        let plan = fixture.plan_with_headers(&["-include", "search-only.h"]);
        assert_eq!(plan.forced_headers, vec![format!("{CWD}/search-only.h")]);
        assert!(!fixture.source.join("search-only.h").exists());
        assert!(
            fixture.key(&plan).is_err(),
            "a same-basename -I candidate is not the declared forced-header fact"
        );

        // The untouched real compiler legitimately searches -I after the
        // missing cwd operand. That invocation belongs on the stock path.
        checked(&mut fixture.compiler_command(&plan));
        let stock = fs::read(fixture.physical(OUTPUT)).unwrap();
        assert!(stock.starts_with(b"\x7fELF"));
        fs::rename(
            fixture.physical(OUTPUT),
            fixture.owner.path().join("stock-search.o"),
        )
        .unwrap();

        fixture.write("search-only.h", "#define SEARCHED_VALUE 17\n");
        let now_present = fixture.compile_plan(&plan);
        assert_ne!(stock, now_present.object);
        fixture.assert_answer(&now_present, 19);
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
fn real_c_and_cxx_spliced_directives_across_block_comments_capture_transitive_headers() {
    for (compiler, language) in compilers() {
        let mut fixture = Fixture::new(&compiler, language);
        let header = r#"#pragma once
# /* This comment crosses a physical line
without ending the directive. */ inc\
lude "le\
af.h"
"#;
        let linkage = match language {
            NativeCompileLanguage::C => "",
            NativeCompileLanguage::Cxx => "extern \"C\" ",
        };
        let source = format!(
            r#"#inc\
lude <val\
ue.h>
{linkage}int native_answer(void) {{ return VALUE + OFFSET; }}
"#
        );
        assert_eq!(
            literal_includes(source.as_bytes()).unwrap(),
            vec!["value.h"]
        );
        assert_eq!(literal_includes(header.as_bytes()).unwrap(), vec!["leaf.h"]);
        fixture.write("late/value.h", header);
        fixture.write("late/leaf.h", "#define VALUE 17\n");
        fixture.write(fixture.filename(), &source);
        let first = fixture.compile(2, "1700000000");
        fixture.assert_answer(&first, 19);

        // Admission uses logical preprocessing lines, while the action still
        // binds the original header bytes passed to the actual compiler.
        let plain_header = "#pragma once\n#include \"leaf.h\"\n";
        assert_eq!(
            literal_includes(plain_header.as_bytes()).unwrap(),
            vec!["leaf.h"]
        );
        fixture.write("late/value.h", plain_header);
        let new_spelling = fixture.compile(2, "1700000000");
        assert_ne!(first.key.action_key, new_spelling.key.action_key);
        assert_eq!(first.object, new_spelling.object);
        fixture.assert_answer(&new_spelling, 19);

        // Restore the split directive: it must still expose the transitive
        // header whose bytes determine the real compiled result.
        fixture.write("late/value.h", header);
        fixture.write("late/leaf.h", "#define VALUE 31\n");
        let changed_header = fixture.compile(2, "1700000000");
        assert_ne!(first.key.action_key, changed_header.key.action_key);
        assert_ne!(first.object, changed_header.object);
        fixture.assert_answer(&changed_header, 33);
    }
}

#[test]
fn real_c_and_cxx_escaped_literals_and_multiline_macros_preserve_bytes_and_invalidation() {
    for (compiler, language) in compilers() {
        let mut fixture = Fixture::new(&compiler, language);
        let header = |value| {
            format!(
                r#"#pragma once
#define VALUE {value}
#define ADD(left, right) \
    ((left) + \
     (right))
"#
            )
        };
        let original_header = header(17);
        assert!(
            literal_includes(original_header.as_bytes())
                .unwrap()
                .is_empty()
        );
        fixture.write("late/value.h", &original_header);
        let linkage = match language {
            NativeCompileLanguage::C => "",
            NativeCompileLanguage::Cxx => "extern \"C\" ",
        };
        let source = format!(
            r#"#include "value.h"
// This is documentation: __TIMESTAMP__, __asm__, and __has_include.
// This continued comment does not read the next physical line: \
#include "../unread-header.h"
static const char message[] = "line\n\t\"quoted\"\\";
const char *native_note = "__TIMESTAMP__ __asm__ __has_include";
{linkage}int native_answer(void) {{
    return ADD(VALUE, OFFSET) + (message[4] == '\n') + (message[5] == '\t')
        + (message[6] == '\"') + ('\\' == '\134') + ('\x41' == 'A');
}}
"#
        );
        assert_eq!(
            literal_includes(source.as_bytes()).unwrap(),
            vec!["value.h"]
        );
        fixture.write(fixture.filename(), &source);
        let first = fixture.compile(2, "1700000000");
        fixture.assert_answer(&first, 24);
        let repeated = fixture.compile(2, "1700000000");
        assert_eq!(first.key.action_key, repeated.key.action_key);
        assert_eq!(first.object, repeated.object);
        assert_eq!(first.output.stdout, repeated.output.stdout);
        assert_eq!(first.output.stderr, repeated.output.stderr);

        // The same actual compiler must interpret CRLF line splices identically.
        // Source bytes remain exact key inputs even when their result agrees.
        let crlf_header = original_header.replace('\n', "\r\n");
        assert!(literal_includes(crlf_header.as_bytes()).unwrap().is_empty());
        fixture.write("late/value.h", &crlf_header);
        let crlf = fixture.compile(2, "1700000000");
        assert_ne!(first.key.action_key, crlf.key.action_key);
        assert_eq!(first.object, crlf.object);
        fixture.assert_answer(&crlf, 24);

        fixture.write("late/value.h", &header(31));
        let changed_header = fixture.compile(2, "1700000000");
        assert_ne!(first.key.action_key, changed_header.key.action_key);
        assert_ne!(first.object, changed_header.object);
        fixture.assert_answer(&changed_header, 38);

        let changed_source = source.replace("\\x41", "\\x42");
        assert_eq!(
            literal_includes(changed_source.as_bytes()).unwrap(),
            vec!["value.h"]
        );
        fixture.write(fixture.filename(), &changed_source);
        let changed_literal = fixture.compile(2, "1700000000");
        assert_ne!(
            changed_header.key.action_key,
            changed_literal.key.action_key
        );
        assert_ne!(changed_header.object, changed_literal.object);
        fixture.assert_answer(&changed_literal, 37);
    }
}

#[test]
fn real_compilers_expose_splice_hidden_reads_that_source_admission_must_refuse() {
    let cases = [
        (
            "presence",
            "#if __has_incl\\\nude(\"../outside.h\")\n#define ANSWER 42\n#else\n#define ANSWER 7\n#endif\n",
            "outside.h",
            None,
            b"#define OUTSIDE_VALUE 42\n".as_slice(),
        ),
        (
            "assembly",
            "__as\\\nm__(\".section .rodata\\n.incbin \\\"../outside.bin\\\"\\n.text\\n\");\n#define ANSWER 7\n",
            "outside.bin",
            Some(b"first external bytes".as_slice()),
            b"other external bytes".as_slice(),
        ),
        (
            "directive after escaped quote",
            "static const char *decoy = \"\\\"/*\";\n#inc\\\nlude \"../outside.h\"\n#define ANSWER (OUTSIDE_VALUE + (decoy[0] == '\\\"'))\n",
            "outside.h",
            Some(b"#define OUTSIDE_VALUE 7\n".as_slice()),
            b"#define OUTSIDE_VALUE 42\n".as_slice(),
        ),
    ];
    for (compiler, language) in compilers() {
        let linkage = match language {
            NativeCompileLanguage::C => "",
            NativeCompileLanguage::Cxx => "extern \"C\" ",
        };
        for (label, body, outside, before, after) in cases {
            let mut fixture = Fixture::new(&compiler, language);
            let source = format!("{body}\n{linkage}int native_answer(void) {{ return ANSWER; }}\n");
            assert!(
                literal_includes(source.as_bytes()).is_err(),
                "admitted {label}"
            );
            fixture.write(fixture.filename(), &source);
            let outside = fixture.owner.path().join(outside);
            if let Some(bytes) = before {
                fs::write(&outside, bytes).unwrap();
            }
            // These compilations deliberately omit source admission to expose
            // why the pure key alone is not publication/serving authority.
            let first = fixture.compile(0, "1700000000");
            fs::write(outside, after).unwrap();
            let changed = fixture.compile(0, "1700000000");
            assert_eq!(first.key.action_key, changed.key.action_key, "{label}");
            assert_ne!(first.object, changed.object, "{label}");
        }

        for source in [
            "const char *stamp = __TIME\\\nSTAMP__;\n",
            "#define JOIN(left, right) left #\\\n# right\nconst char *stamp = JOIN(__TIME, STAMP__);\n",
        ] {
            let mut fixture = Fixture::new(&compiler, language);
            assert!(literal_includes(source.as_bytes()).is_err());
            fixture.write(fixture.filename(), source);
            // Actual compiler acceptance proves these are meaningful negative
            // fixtures rather than merely malformed source strings.
            let compiled = fixture.compile(0, "1700000000");
            assert!(compiled.output.stdout.is_empty());
        }
    }
}

#[test]
fn real_cxx_macro_discarded_preprocessing_numbers_cannot_hide_external_reads() {
    for (compiler, language) in compilers()
        .into_iter()
        .filter(|(_, language)| *language == NativeCompileLanguage::Cxx)
    {
        let mut fixture = Fixture::new(&compiler, language);
        // These apostrophes belong to preprocessing numbers, not character
        // literals. The macro discards them before semantic number validation.
        // Treating them as quotes would mask the real assembly between them.
        let source = r#"#define IGNORE(...)
IGNORE(1e+'0) __asm__(".section .rodata\n.incbin \"../outside.bin\"\n.text\n"); IGNORE(1e+'0)
"#;
        assert!(literal_includes(source.as_bytes()).is_err());
        fixture.write(fixture.filename(), source);
        let outside = fixture.owner.path().join("outside.bin");
        fs::write(&outside, b"first external bytes").unwrap();
        // Compile despite the refusal only to prove the rejected operation's
        // observable read lies outside the deliberately incomplete key.
        let first = fixture.compile(0, "1700000000");
        fs::write(&outside, b"other external bytes").unwrap();
        let changed = fixture.compile(0, "1700000000");
        assert_eq!(first.key.action_key, changed.key.action_key);
        assert_ne!(first.object, changed.object);

        let timestamp = r#"#define IGNORE(...)
IGNORE(1e+'0) const char *stamp = __TIMESTAMP__; IGNORE(1e+'0)
"#;
        assert!(literal_includes(timestamp.as_bytes()).is_err());
        fixture.write(fixture.filename(), timestamp);
        let compiled = fixture.compile(0, "1700000000");
        assert!(compiled.output.stdout.is_empty());
    }
}

#[test]
#[ignore = "requires an actual Clang driver selected with RABS_NATIVE_TEST_CLANG; no namespace required"]
fn real_clang_explicit_linux_targets_emit_the_keyed_architecture() {
    let compiler = PathBuf::from(
        std::env::var_os("RABS_NATIVE_TEST_CLANG").expect("select a real Clang compiler"),
    );
    assert!(compiler.is_absolute() && compiler.is_file());
    let mut selected = vec![(compiler, NativeCompileLanguage::C)];
    if let Some(compiler) = std::env::var_os("RABS_NATIVE_TEST_CLANGXX") {
        selected.push((PathBuf::from(compiler), NativeCompileLanguage::Cxx));
    }
    for (compiler, language) in selected {
        let mut fixture = Fixture::new(&compiler, language);
        assert!(fixture.clang);
        let linkage = match language {
            NativeCompileLanguage::C => "",
            NativeCompileLanguage::Cxx => "extern \"C\" ",
        };
        fixture.write(
            fixture.filename(),
            &format!(
                "{linkage}int native_answer(void) {{ return OFFSET + sizeof(void *) + 32; }}\n"
            ),
        );
        let base = fixture.plan(2, "1700000000");
        let mut distinct_keys = Vec::new();
        for (target, expected_machine) in [
            ("x86_64-unknown-linux-gnu", 62_u16),
            ("x86_64-unknown-linux-musl", 62),
            ("aarch64-unknown-linux-gnu", 183),
            ("aarch64-unknown-linux-musl", 183),
        ] {
            for frame_flag in ["-momit-leaf-frame-pointer", "-mno-omit-leaf-frame-pointer"] {
                let mut equivalent_objects = Vec::new();
                for target_args in [
                    vec![format!("--target={target}")],
                    vec!["-target".into(), target.into()],
                ] {
                    let mut argv = base.argv.clone();
                    argv.extend(target_args);
                    argv.push(frame_flag.into());
                    let plan = plan_native_compile(NativeCompileRequest {
                        argv: &argv,
                        cwd: CWD,
                        env: &base.env,
                    })
                    .unwrap();
                    assert_eq!(plan.argv, argv, "target arguments must remain byte-exact");
                    let first = fixture.compile_plan(&plan);
                    assert_eq!(&first.object[..6], b"\x7fELF\x02\x01", "{target}");
                    assert_eq!(&first.object[16..18], &[1, 0], "relocatable ELF: {target}");
                    assert_eq!(
                        u16::from_le_bytes([first.object[18], first.object[19]]),
                        expected_machine,
                        "the real compiler emitted the wrong machine for {target}"
                    );
                    assert!(
                        !distinct_keys.contains(&first.key.action_key),
                        "target, argument spelling, or frame-pointer flags aliased"
                    );
                    distinct_keys.push(first.key.action_key.clone());
                    let repeated = fixture.compile_plan(&plan);
                    assert_eq!(first.key.action_key, repeated.key.action_key);
                    assert_eq!(first.object, repeated.object);
                    assert_eq!(first.output.stdout, repeated.output.stdout);
                    assert_eq!(first.output.stderr, repeated.output.stderr);
                    let host_gnu = (cfg!(target_arch = "x86_64")
                        && target == "x86_64-unknown-linux-gnu")
                        || (cfg!(target_arch = "aarch64") && target == "aarch64-unknown-linux-gnu");
                    if host_gnu {
                        fixture.assert_answer(&first, 42);
                    }
                    equivalent_objects.push(first.object);
                }
                assert_eq!(equivalent_objects[0], equivalent_objects[1]);
            }
        }
        assert_eq!(distinct_keys.len(), 16);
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
