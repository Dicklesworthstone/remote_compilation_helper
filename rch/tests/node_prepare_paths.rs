//! Execute the same preparation script embedded in the remote command builder
//! with real executable search paths, pure-Rust fixtures, and binary stdin
//! fidelity (RULE 0.75 / `bd-ymtg5`).
#![forbid(unsafe_code)]

#[cfg(not(unix))]
fn main() {}

#[cfg(unix)]
fn main() {
    unix_impl::main();
}

#[cfg(unix)]
mod unix_impl {
    use serde_json::{Value, json};
    use std::collections::BTreeMap;
    use std::fs::{self, OpenOptions, Permissions};
    use std::io::{Read, Write};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};
    use std::time::{Duration, Instant};

    const SCRIPT: &str = include_str!("../src/transfer/node_prepare.sh");

    fn posix_quote(value: &str) -> String {
        let mut quoted = String::with_capacity(value.len() + 2);
        quoted.push('\'');
        for ch in value.chars() {
            if ch == '\'' {
                quoted.push_str("'\\''");
            } else {
                quoted.push(ch);
            }
        }
        quoted.push('\'');
        quoted
    }

    fn hex_encode(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            out.push(HEX[usize::from(byte >> 4)] as char);
            out.push(HEX[usize::from(byte & 0x0f)] as char);
        }
        out
    }

    fn hex_decode(text: &str) -> Vec<u8> {
        let bytes = text.as_bytes();
        let (pairs, remainder) = bytes.as_chunks::<2>();
        assert!(remainder.is_empty(), "odd hex length");
        let nibble = |b: u8| match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            other => panic!("invalid hex byte: {other}"),
        };
        let mut out = Vec::with_capacity(pairs.len());
        for pair in pairs {
            out.push((nibble(pair[0]) << 4) | nibble(pair[1]));
        }
        out
    }

    fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        haystack
            .windows(needle.len())
            .any(|window| window == needle)
    }

    fn run_fake_wkr(args: &[String]) -> ! {
        let mut stdin_bytes = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut stdin_bytes);
        let cwd = std::env::current_dir()
            .expect("fake-wkr cwd")
            .to_string_lossy()
            .into_owned();
        let record = json!({
            "args": args,
            "cwd": cwd,
            "stdin": hex_encode(&stdin_bytes),
        });
        let log_path = std::env::var_os("RCH_TEST_PREPARE_LOG").expect("RCH_TEST_PREPARE_LOG");
        fs::write(log_path, record.to_string()).expect("write preparation log");

        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "fixture preparation diagnostic");
        let _ = stderr.flush();

        let mut stdout = std::io::stdout().lock();
        if let Ok(hex) = std::env::var("RCH_TEST_PREPARE_RESPONSE_HEX") {
            let _ = stdout.write_all(&hex_decode(&hex));
        } else if args.first().map(String::as_str) == Some("prepare-proof") {
            let _ = writeln!(stdout, "RCH_PREPARED_DEPENDENCIES_VERIFIED");
        } else {
            let mut marker = String::from("RCH_PREPARED_NODE_MODULES");
            if args.iter().any(|arg| arg == "--workspace-root") {
                let parents = std::env::var("RCH_TEST_PREPARE_ROOT_PARENTS")
                    .unwrap_or_else(|_| "0".to_owned());
                marker.push(':');
                marker.push_str(&parents);
            }
            let _ = writeln!(stdout, "{marker}");
        }
        let _ = stdout.flush();

        let exit_code: i32 = std::env::var("RCH_TEST_PREPARE_EXIT")
            .expect("RCH_TEST_PREPARE_EXIT")
            .parse()
            .expect("numeric RCH_TEST_PREPARE_EXIT");
        std::process::exit(exit_code);
    }

    fn run_fake_tsc(origin: &str, args: &[String]) -> ! {
        let mut stdin_bytes = Vec::new();
        let _ = std::io::stdin().read_to_end(&mut stdin_bytes);
        let executed_path = std::env::var_os("RCH_TEST_EXECUTED").expect("RCH_TEST_EXECUTED");
        let mut log = OpenOptions::new()
            .create(true)
            .append(true)
            .open(executed_path)
            .expect("open executed log");
        writeln!(log, "{origin}").expect("append executed log");

        let cwd = std::env::current_dir()
            .expect("fake-tsc cwd")
            .to_string_lossy()
            .into_owned();
        let report = json!({
            "origin": origin,
            "cwd": cwd,
            "args": args,
            "stdin": hex_encode(&stdin_bytes),
        });
        let mut stdout = std::io::stdout().lock();
        writeln!(stdout, "{report}").expect("write fake-tsc report");
        let _ = stdout.flush();
        std::process::exit(7);
    }

    #[derive(Default)]
    struct InvokeOpts<'a> {
        destination: Option<&'a Path>,
        arguments: &'a [&'a str],
        data: &'a [u8],
        runtime: Option<&'a str>,
        prefix: &'a str,
        proof_root: Option<&'a Path>,
        boundary: Option<&'a Path>,
    }

    struct Fixture {
        _temp: tempfile::TempDir,
        root: PathBuf,
        project: PathBuf,
        tools: PathBuf,
        self_exe: String,
        shell: String,
        env: BTreeMap<String, String>,
    }

    impl Fixture {
        fn new() -> Self {
            let temp = tempfile::Builder::new()
                .prefix("rch-prepared-tools-")
                .tempdir()
                .expect("create prepared-tools fixture root");
            let root = fs::canonicalize(temp.path()).expect("canonicalize fixture root");
            let project = root.join("project");
            let tools = root.join("worker-tools");
            fs::create_dir(&project).unwrap();
            fs::create_dir(&tools).unwrap();

            let self_exe = std::env::current_exe()
                .expect("current_exe")
                .to_str()
                .expect("UTF-8 test exe path")
                .to_owned();
            let shell = std::env::var("RCH_TEST_SHELL").unwrap_or_else(|_| "/bin/sh".to_owned());

            let mut env: BTreeMap<String, String> = std::env::vars().collect();
            env.remove("RCH_TEST_PREPARE_RESPONSE_HEX");
            env.remove("RCH_TEST_PREPARE_ROOT_PARENTS");
            env.insert(
                "PATH".to_owned(),
                format!("{}:/usr/bin:/bin", tools.display()),
            );
            env.insert(
                "RCH_TEST_PREPARE_LOG".to_owned(),
                root.join("preparation.json").to_string_lossy().into_owned(),
            );
            env.insert(
                "RCH_TEST_EXECUTED".to_owned(),
                root.join("executed").to_string_lossy().into_owned(),
            );
            env.insert("RCH_TEST_PREPARE_EXIT".to_owned(), "0".to_owned());

            let fixture = Self {
                _temp: temp,
                root,
                project,
                tools,
                self_exe,
                shell,
                env,
            };
            fixture.write_wrapper(
                &fixture.tools.join("rch-wkr"),
                &format!(
                    "exec {} --fake-wkr \"$@\"\n",
                    posix_quote(&fixture.self_exe)
                ),
            );
            fixture.compiler(&fixture.tools, "global");
            fixture
        }

        fn write_wrapper(&self, path: &Path, body: &str) {
            fs::write(path, format!("#!/bin/sh\n{body}")).expect("write wrapper");
            fs::set_permissions(path, Permissions::from_mode(0o700)).expect("chmod wrapper");
        }

        fn compiler(&self, directory: &Path, origin: &str) {
            fs::create_dir_all(directory).unwrap();
            self.write_wrapper(
                &directory.join("tsc"),
                &format!(
                    "exec {} --fake-tsc {} \"$@\"\n",
                    posix_quote(&self.self_exe),
                    posix_quote(origin)
                ),
            );
        }

        fn package(&self) {
            fs::write(
                self.project.join("package.json"),
                "{\"name\":\"fixture\",\"version\":\"1.0.0\"}\n",
            )
            .unwrap();
        }

        fn workspace_member(&mut self) -> PathBuf {
            let workspace = self.root.join("workspace with 'quotes' $literal");
            fs::rename(&self.project, &workspace).unwrap();
            fs::write(
                workspace.join("package.json"),
                "{\"workspaces\":[\"packages/*\"]}\n",
            )
            .unwrap();
            self.project = workspace.join("packages/app");
            fs::create_dir_all(&self.project).unwrap();
            self.package();
            workspace
        }

        fn invoke(&self, opts: &InvokeOpts<'_>) -> Output {
            let runtime = opts.runtime.unwrap_or("node");
            let mut argv: Vec<String> = vec![
                "-c".to_owned(),
                format!("{}{SCRIPT}", opts.prefix),
                "rch-prepare".to_owned(),
                runtime.to_owned(),
            ];
            if let Some(boundary) = opts.boundary {
                argv.push("--preparation-boundary".to_owned());
                argv.push(boundary.to_string_lossy().into_owned());
            }
            if let Some(proof_root) = opts.proof_root {
                argv.push("--source-proof".to_owned());
                argv.push("a".repeat(64));
                argv.push("b".repeat(64));
                argv.push("--preparation-root".to_owned());
                argv.push(proof_root.to_string_lossy().into_owned());
            }
            if let Some(destination) = opts.destination {
                argv.push(self.shell.clone());
                argv.push("-c".to_owned());
                argv.push("cd \"$1\" || exit 93; shift; exec tsc \"$@\"".to_owned());
                argv.push("workload".to_owned());
                argv.push(destination.to_string_lossy().into_owned());
                argv.extend(opts.arguments.iter().map(|arg| (*arg).to_owned()));
            } else {
                argv.push("tsc".to_owned());
                argv.extend(opts.arguments.iter().map(|arg| (*arg).to_owned()));
            }

            let mut child = Command::new(&self.shell)
                .args(&argv)
                .current_dir(&self.project)
                .env_clear()
                .envs(&self.env)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn node_prepare shell");

            let mut stdin = child.stdin.take().expect("piped stdin");
            let data = opts.data.to_vec();
            let writer = std::thread::spawn(move || {
                let _ = stdin.write_all(&data);
            });
            let mut stdout = child.stdout.take().expect("piped stdout");
            let mut stderr = child.stderr.take().expect("piped stderr");
            let out_reader = std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stdout.read_to_end(&mut buf);
                buf
            });
            let err_reader = std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stderr.read_to_end(&mut buf);
                buf
            });

            let deadline = Instant::now() + Duration::from_secs(30);
            let status = loop {
                match child.try_wait().expect("poll node_prepare shell") {
                    Some(status) => break status,
                    None if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    None => {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = writer.join();
                        let out = out_reader.join().unwrap_or_default();
                        let err = err_reader.join().unwrap_or_default();
                        panic!(
                            "node_prepare shell timed out after 30s (shell={}, runtime={runtime}, cwd={}, args={:?})\nstdout={}\nstderr={}",
                            self.shell,
                            self.project.display(),
                            opts.arguments,
                            String::from_utf8_lossy(&out),
                            String::from_utf8_lossy(&err),
                        );
                    }
                }
            };
            let _ = writer.join();
            let stdout = out_reader.join().expect("stdout reader");
            let stderr = err_reader.join().expect("stderr reader");
            Output {
                status,
                stdout,
                stderr,
            }
        }

        fn assert_tool(
            &self,
            result: &Output,
            origin: &str,
            args: &[&str],
            data: &[u8],
            cwd: Option<&Path>,
        ) -> Value {
            assert_eq!(
                result.status.code(),
                Some(7),
                "stderr={}",
                String::from_utf8_lossy(&result.stderr)
            );
            let report: Value = serde_json::from_slice(&result.stdout).unwrap_or_else(|err| {
                panic!(
                    "expected JSON report from fake tsc: {err}\nstdout={}\nstderr={}",
                    String::from_utf8_lossy(&result.stdout),
                    String::from_utf8_lossy(&result.stderr)
                )
            });
            let expected_cwd = cwd.unwrap_or(&self.project).to_string_lossy().into_owned();
            assert_eq!(
                report,
                json!({
                    "origin": origin,
                    "cwd": expected_cwd,
                    "args": args,
                    "stdin": hex_encode(data),
                })
            );
            report
        }

        fn read_preparation_log(&self) -> Value {
            serde_json::from_slice(&fs::read(self.root.join("preparation.json")).unwrap())
                .expect("parse preparation.json")
        }
    }

    fn binary_payload(repeats: usize) -> Vec<u8> {
        let mut data = Vec::with_capacity(256 * repeats + 6);
        for _ in 0..repeats {
            data.extend(0u8..=255u8);
        }
        data.extend_from_slice(b"tail\x00\xff");
        data
    }

    fn test_changed_cwd_keeps_the_prepared_compiler_for_node_and_bun() {
        let fixture = Fixture::new();
        fixture.package();
        fixture.compiler(&fixture.project.join("node_modules/.bin"), "prepared");
        let nested = fixture.project.join("packages/app");
        fixture.compiler(&nested.join("node_modules/.bin"), "different-package");
        for runtime in ["node", "bun"] {
            let result = fixture.invoke(&InvokeOpts {
                destination: Some(&nested),
                runtime: Some(runtime),
                ..Default::default()
            });
            fixture.assert_tool(&result, "prepared", &[], b"", Some(&nested));
            assert_eq!(
                fixture.read_preparation_log(),
                json!({
                    "args": ["prepare", "--project", ".", "--runtime", runtime,
                             "--execution-layout", "--workspace-root"],
                    "cwd": fixture.project.to_string_lossy(),
                    "stdin": "",
                })
            );
            assert!(bytes_contains(
                &result.stderr,
                b"fixture preparation diagnostic"
            ));
        }
    }

    fn test_directory_change_cannot_fall_back_to_global_compiler() {
        let fixture = Fixture::new();
        fixture.package();
        fixture.compiler(&fixture.project.join("node_modules/.bin"), "prepared");
        let nested = fixture.project.join("src");
        fs::create_dir(&nested).unwrap();
        let result = fixture.invoke(&InvokeOpts {
            destination: Some(&nested),
            ..Default::default()
        });
        fixture.assert_tool(&result, "prepared", &[], b"", Some(&nested));
    }

    fn test_workspace_hoisted_tools_keep_member_cwd_arguments_and_binary_stdin() {
        let mut fixture = Fixture::new();
        let workspace = fixture.workspace_member();
        fixture.compiler(&workspace.join("node_modules/.bin"), "workspace");
        let nested = fixture.project.join("src");
        fs::create_dir(&nested).unwrap();
        let arguments = ["", "--project", "space 'quotes' $() ;", "café"];
        let data = binary_payload(64);
        for runtime in ["node", "bun"] {
            let result = fixture.invoke(&InvokeOpts {
                destination: Some(&nested),
                arguments: &arguments,
                data: &data,
                runtime: Some(runtime),
                proof_root: Some(&workspace),
                ..Default::default()
            });
            fixture.assert_tool(&result, "workspace", &arguments, &data, Some(&nested));
            assert_eq!(
                fixture.read_preparation_log(),
                json!({
                    "args": [
                        "prepare-proof", "--mode", "verify", "--project",
                        workspace.to_string_lossy(), "--runtime", runtime,
                        "--expected-request-digest", "a".repeat(64),
                        "--expected-attestation-digest", "b".repeat(64),
                        "--invocation-project", ".",
                    ],
                    "cwd": fixture.project.to_string_lossy(),
                    "stdin": "",
                })
            );
        }
    }

    fn test_workspace_member_tools_precede_hoisted_and_global_tools() {
        let mut fixture = Fixture::new();
        let workspace = fixture.workspace_member();
        fixture.compiler(&workspace.join("node_modules/.bin"), "workspace");
        fixture.compiler(&fixture.project.join("node_modules/.bin"), "member");
        let r1 = fixture.invoke(&InvokeOpts {
            proof_root: Some(&workspace),
            ..Default::default()
        });
        fixture.assert_tool(&r1, "member", &[], b"", None);
        let r2 = fixture.invoke(&InvokeOpts {
            destination: Some(&workspace),
            proof_root: Some(&workspace),
            ..Default::default()
        });
        fixture.assert_tool(&r2, "member", &[], b"", Some(&workspace));
    }

    fn test_normal_workspace_preparation_serves_hoisted_tools_without_changing_cwd() {
        let mut fixture = Fixture::new();
        let workspace = fixture.workspace_member();
        fixture
            .env
            .insert("RCH_TEST_PREPARE_ROOT_PARENTS".to_owned(), "2".to_owned());
        fixture.compiler(&workspace.join("node_modules/.bin"), "workspace");
        let data = binary_payload(1);
        let arguments = ["--project", "member config 'literal' $.json"];
        let r1 = fixture.invoke(&InvokeOpts {
            arguments: &arguments,
            data: &data,
            ..Default::default()
        });
        fixture.assert_tool(&r1, "workspace", &arguments, &data, None);
        let prepared = fixture.read_preparation_log();
        assert_eq!(prepared["cwd"], fixture.project.to_string_lossy().as_ref());
        assert_eq!(prepared["stdin"], "");
        assert_eq!(
            prepared["args"],
            json!([
                "prepare",
                "--project",
                ".",
                "--runtime",
                "node",
                "--execution-layout",
                "--workspace-root"
            ])
        );
        fixture.compiler(&fixture.project.join("node_modules/.bin"), "member");
        let r2 = fixture.invoke(&InvokeOpts {
            destination: Some(&workspace),
            ..Default::default()
        });
        fixture.assert_tool(&r2, "member", &[], b"", Some(&workspace));
    }

    fn test_layout_decode_runs_od_once_even_on_refusal() {
        use rch_common::node_workspace_fs::MAX_ROOT_PARENTS;

        for (depth, proof, status) in [
            (0, false, 0),
            (10, false, 0),
            (MAX_ROOT_PARENTS, false, 0),
            (0, false, 73),
            (0, true, 0),
            (0, true, 10),
        ] {
            let mut fixture = Fixture::new();
            let root = fixture.project.clone();
            fixture.compiler(&root.join("node_modules/.bin"), "hoisted");
            for _ in 0..depth {
                fixture.project.push("d");
            }
            fs::create_dir_all(&fixture.project).unwrap();
            fixture.package();
            fixture.env.insert(
                "RCH_TEST_PREPARE_ROOT_PARENTS".to_owned(),
                depth.to_string(),
            );
            fixture
                .env
                .insert("RCH_TEST_PREPARE_EXIT".to_owned(), status.to_string());
            let result = fixture.invoke(&InvokeOpts {
                // A PATH shim misses shells that run od as a built-in applet.
                prefix: "od() { printf x >> \"$RCH_TEST_PREPARE_LOG.od\"; command od \"$@\"; }\n",
                proof_root: proof.then_some(root.as_path()),
                ..Default::default()
            });
            if status == 0 {
                fixture.assert_tool(&result, "hoisted", &[], b"", None);
            } else {
                assert_eq!(result.status.code(), Some(121));
                assert!(result.stdout.is_empty());
                assert!(!fixture.root.join("executed").exists());
            }
            assert_eq!(
                fs::read(fixture.root.join("preparation.json.od")).unwrap(),
                b"x",
                "depth={depth} proof={proof} status={status}"
            );
        }
    }

    fn test_malformed_workspace_selectors_never_authorize_execution() {
        let mut fixture = Fixture::new();
        fixture.package();
        fixture.compiler(&fixture.project.join("node_modules/.bin"), "prepared");
        let mut long_response = b"RCH_PREPARED_NODE_MODULES:0\n".to_vec();
        long_response.extend(std::iter::repeat_n(b'x', 300));
        let mut padded_status = b"RCH_PREPARED_NODE_MODULES:0\nRCH_PREPARE_STATUS:0".to_vec();
        padded_status.resize(300, b'\n');
        let cases: &[&[u8]] = &[
            b"RCH_PREPARED_NODE_MODULES:65\n",
            b"RCH_PREPARED_NODE_MODULES:-1\n",
            b"RCH_PREPARED_NODE_MODULES:00\n",
            b"RCH_PREPARED_NODE_MODULES:07\n",
            b"RCH_PREPARED_NODE_MODULES:1:0\n",
            b"RCH_PREPARED_NODE_MODULES:1+1\n",
            b"RCH_PREPARED_NODE_MODULES:0\n\n",
            b"RCH_PREPARED_NODE_MODULES:0\x00\n",
            b"RCH_PREPARED_NODE_MODULES:0\xff\n",
            b"RCH_PREPARED_NODE_MODULES:0\nRCH_PREPARE_STATUS:0",
            &long_response,
            &padded_status,
        ];
        for &response in cases {
            fixture.env.insert(
                "RCH_TEST_PREPARE_RESPONSE_HEX".to_owned(),
                hex_encode(response),
            );
            let result = fixture.invoke(&InvokeOpts::default());
            assert_eq!(
                result.status.code(),
                Some(121),
                "response={response:?} stderr={}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert!(result.stdout.is_empty());
            assert!(!fixture.root.join("executed").exists());
        }
    }

    fn test_bounded_normal_subdirectory_uses_intermediate_member_tools() {
        let mut fixture = Fixture::new();
        let workspace = fixture.workspace_member();
        fixture.compiler(&workspace.join("node_modules/.bin"), "workspace");
        fixture.compiler(&fixture.project.join("node_modules/.bin"), "member");
        fixture.project = fixture.project.join("src");
        fs::create_dir(&fixture.project).unwrap();
        fixture
            .env
            .insert("RCH_TEST_PREPARE_ROOT_PARENTS".to_owned(), "3".to_owned());
        let data = b"member cwd input\x00\xff";
        let result = fixture.invoke(&InvokeOpts {
            boundary: Some(&workspace),
            data,
            ..Default::default()
        });
        fixture.assert_tool(&result, "member", &[], data, None);
        let prepared = fixture.read_preparation_log();
        assert_eq!(prepared["cwd"], fixture.project.to_string_lossy().as_ref());
        let args = prepared["args"].as_array().expect("args array");
        assert_eq!(
            &args[args.len() - 2..],
            &[
                json!("--preparation-boundary"),
                json!(workspace.to_string_lossy())
            ]
        );
    }

    fn test_failed_workspace_proof_never_runs_a_hoisted_tool() {
        let mut fixture = Fixture::new();
        let workspace = fixture.workspace_member();
        fixture.compiler(&workspace.join("node_modules/.bin"), "workspace");
        fixture
            .env
            .insert("RCH_TEST_PREPARE_EXIT".to_owned(), "73".to_owned());
        let result = fixture.invoke(&InvokeOpts {
            proof_root: Some(&workspace),
            ..Default::default()
        });
        assert_eq!(result.status.code(), Some(121));
        assert!(result.stdout.is_empty());
        assert!(!fixture.root.join("executed").exists());
        let prepared = fixture.read_preparation_log();
        assert_eq!(prepared["args"][0], "prepare-proof");
        assert_eq!(prepared["args"][4], workspace.to_string_lossy().as_ref());
        assert!(bytes_contains(&result.stderr, b"the command was not run"));
    }

    fn test_relative_workspace_root_is_refused_before_verification() {
        let mut fixture = Fixture::new();
        let _workspace = fixture.workspace_member();
        let result = fixture.invoke(&InvokeOpts {
            proof_root: Some(Path::new("../..")),
            ..Default::default()
        });
        assert_eq!(result.status.code(), Some(121));
        assert!(result.stdout.is_empty());
        assert!(!fixture.root.join("preparation.json").exists());
        assert!(!fixture.root.join("executed").exists());
    }

    fn test_special_path_bytes_and_literal_workload_arguments_survive() {
        let mut fixture = Fixture::new();
        let moved = fixture.root.join("project with 'quotes' $literal\n\n");
        fs::rename(&fixture.project, &moved).unwrap();
        fixture.project = moved;
        fixture.package();
        fixture.compiler(&fixture.project.join("node_modules/.bin"), "prepared");
        let nested = fixture.project.join("nested");
        fs::create_dir(&nested).unwrap();
        let arguments = [
            "",
            "--project",
            "space 'quotes' $() ;",
            "line\nargument",
            "café",
        ];
        let data = binary_payload(64);
        let result = fixture.invoke(&InvokeOpts {
            destination: Some(&nested),
            arguments: &arguments,
            data: &data,
            ..Default::default()
        });
        fixture.assert_tool(&result, "prepared", &arguments, &data, Some(&nested));
    }

    fn test_bin_directory_alias_uses_its_prepared_physical_directory() {
        let fixture = Fixture::new();
        fixture.package();
        let actual = fixture.root.join("package-manager-store").join("bin\n\n");
        fixture.compiler(&actual, "prepared-store");
        fs::create_dir(fixture.project.join("node_modules")).unwrap();
        symlink(&actual, fixture.project.join("node_modules/.bin")).unwrap();
        let nested = fixture.project.join("nested");
        fs::create_dir(&nested).unwrap();
        let result = fixture.invoke(&InvokeOpts {
            destination: Some(&nested),
            ..Default::default()
        });
        fixture.assert_tool(&result, "prepared-store", &[], b"", Some(&nested));
    }

    fn test_ambient_pwd_and_cdpath_do_not_choose_tool_directory() {
        let mut fixture = Fixture::new();
        fixture.package();
        fixture.compiler(&fixture.project.join("node_modules/.bin"), "prepared");
        let wrong = fixture.root.join("ambient");
        fixture.compiler(&wrong.join("node_modules/.bin"), "ambient");
        let wrong_str = wrong.to_string_lossy().into_owned();
        fixture.env.insert("PWD".to_owned(), wrong_str.clone());
        fixture.env.insert("CDPATH".to_owned(), wrong_str);
        let nested = fixture.project.join("nested");
        fs::create_dir(&nested).unwrap();
        let result = fixture.invoke(&InvokeOpts {
            destination: Some(&nested),
            ..Default::default()
        });
        fixture.assert_tool(&result, "prepared", &[], b"", Some(&nested));
    }

    fn test_colon_path_refuses_instead_of_splitting_executable_search_roots() {
        let mut fixture = Fixture::new();
        let moved = fixture.root.join("project:other");
        fs::rename(&fixture.project, &moved).unwrap();
        fixture.project = moved;
        fixture.package();
        fixture.compiler(&fixture.project.join("node_modules/.bin"), "prepared");
        let result = fixture.invoke(&InvokeOpts::default());
        assert_eq!(result.status.code(), Some(121));
        assert!(result.stdout.is_empty());
        assert!(bytes_contains(&result.stderr, b"PATH separator"));
        assert!(!fixture.root.join("executed").exists());
    }

    fn test_resolution_failure_starts_no_workload() {
        let fixture = Fixture::new();
        fixture.package();
        fixture.compiler(&fixture.project.join("node_modules/.bin"), "prepared");
        let result = fixture.invoke(&InvokeOpts {
            prefix: "pwd() { return 19; }\n",
            ..Default::default()
        });
        assert_eq!(result.status.code(), Some(121));
        assert!(result.stdout.is_empty());
        assert!(bytes_contains(
            &result.stderr,
            b"tool directory is unavailable"
        ));
        assert!(!fixture.root.join("executed").exists());
    }

    fn test_failed_preparation_does_not_run_any_compiler() {
        let mut fixture = Fixture::new();
        fixture.package();
        fixture.compiler(&fixture.project.join("node_modules/.bin"), "prepared");
        fixture
            .env
            .insert("RCH_TEST_PREPARE_EXIT".to_owned(), "31".to_owned());
        let result = fixture.invoke(&InvokeOpts::default());
        assert_eq!(result.status.code(), Some(121));
        assert!(result.stdout.is_empty());
        assert!(bytes_contains(
            &result.stderr,
            b"preparation failed or returned an unknown layout"
        ));
        assert!(!fixture.root.join("executed").exists());
    }

    fn test_without_package_manifest_original_path_is_preserved() {
        let fixture = Fixture::new();
        fixture.compiler(&fixture.project.join("node_modules/.bin"), "unprepared");
        let result = fixture.invoke(&InvokeOpts::default());
        fixture.assert_tool(&result, "global", &[], b"", None);
        assert!(!fixture.root.join("preparation.json").exists());
    }

    fn test_without_project_tools_existing_global_tool_still_works() {
        let fixture = Fixture::new();
        fixture.package();
        let data = b"unconsumed workload stdin";
        let result = fixture.invoke(&InvokeOpts {
            arguments: &["--version"],
            data,
            ..Default::default()
        });
        fixture.assert_tool(&result, "global", &["--version"], data, None);
    }

    fn run_suite(args: &[String], tests: &[(&str, fn())]) {
        let mut list_only = false;
        let mut exact = false;
        let mut ignored_only = false;
        let mut filters = Vec::new();
        let mut skip_next = false;
        for arg in args.iter().skip(1) {
            if skip_next {
                skip_next = false;
                continue;
            }
            match arg.as_str() {
                "--list" => list_only = true,
                "--exact" => exact = true,
                "--ignored" => ignored_only = true,
                "--nocapture" | "--show-output" | "--include-ignored" | "--quiet" | "-q" => {}
                "--format" | "--test-threads" | "--color" => skip_next = true,
                s if s.starts_with("--") => {}
                other => filters.push(other),
            }
        }

        let selected: Vec<(&str, fn())> = if ignored_only {
            Vec::new()
        } else {
            tests
                .iter()
                .copied()
                .filter(|(name, _)| {
                    filters.is_empty()
                        || filters.iter().any(|filter| {
                            if exact {
                                name == filter
                            } else {
                                name.contains(filter)
                            }
                        })
                })
                .collect()
        };

        if list_only {
            for (name, _) in &selected {
                println!("{name}: test");
            }
            return;
        }

        println!("\nrunning {} tests", selected.len());
        let mut passed = 0usize;
        for (name, test_fn) in selected {
            test_fn();
            println!("test {name} ... ok");
            passed += 1;
        }
        println!("\ntest result: ok. {passed} passed; 0 failed; 0 ignored; 0 measured");
    }

    pub(super) fn main() {
        let args: Vec<String> = std::env::args().collect();
        if args.get(1).map(String::as_str) == Some("--fake-wkr") {
            run_fake_wkr(&args[2..]);
        }
        if args.get(1).map(String::as_str) == Some("--fake-tsc") {
            let origin = args.get(2).expect("fake-tsc origin");
            run_fake_tsc(origin, &args[3..]);
        }

        let tests: &[(&str, fn())] = &[
            (
                "changed_cwd_keeps_the_prepared_compiler_for_node_and_bun",
                test_changed_cwd_keeps_the_prepared_compiler_for_node_and_bun,
            ),
            (
                "directory_change_cannot_fall_back_to_global_compiler",
                test_directory_change_cannot_fall_back_to_global_compiler,
            ),
            (
                "workspace_hoisted_tools_keep_member_cwd_arguments_and_binary_stdin",
                test_workspace_hoisted_tools_keep_member_cwd_arguments_and_binary_stdin,
            ),
            (
                "workspace_member_tools_precede_hoisted_and_global_tools",
                test_workspace_member_tools_precede_hoisted_and_global_tools,
            ),
            (
                "normal_workspace_preparation_serves_hoisted_tools_without_changing_cwd",
                test_normal_workspace_preparation_serves_hoisted_tools_without_changing_cwd,
            ),
            (
                "layout_decode_runs_od_once_even_on_refusal",
                test_layout_decode_runs_od_once_even_on_refusal,
            ),
            (
                "malformed_workspace_selectors_never_authorize_execution",
                test_malformed_workspace_selectors_never_authorize_execution,
            ),
            (
                "bounded_normal_subdirectory_uses_intermediate_member_tools",
                test_bounded_normal_subdirectory_uses_intermediate_member_tools,
            ),
            (
                "failed_workspace_proof_never_runs_a_hoisted_tool",
                test_failed_workspace_proof_never_runs_a_hoisted_tool,
            ),
            (
                "relative_workspace_root_is_refused_before_verification",
                test_relative_workspace_root_is_refused_before_verification,
            ),
            (
                "special_path_bytes_and_literal_workload_arguments_survive",
                test_special_path_bytes_and_literal_workload_arguments_survive,
            ),
            (
                "bin_directory_alias_uses_its_prepared_physical_directory",
                test_bin_directory_alias_uses_its_prepared_physical_directory,
            ),
            (
                "ambient_pwd_and_cdpath_do_not_choose_tool_directory",
                test_ambient_pwd_and_cdpath_do_not_choose_tool_directory,
            ),
            (
                "colon_path_refuses_instead_of_splitting_executable_search_roots",
                test_colon_path_refuses_instead_of_splitting_executable_search_roots,
            ),
            (
                "resolution_failure_starts_no_workload",
                test_resolution_failure_starts_no_workload,
            ),
            (
                "failed_preparation_does_not_run_any_compiler",
                test_failed_preparation_does_not_run_any_compiler,
            ),
            (
                "without_package_manifest_original_path_is_preserved",
                test_without_package_manifest_original_path_is_preserved,
            ),
            (
                "without_project_tools_existing_global_tool_still_works",
                test_without_project_tools_existing_global_tool_still_works,
            ),
        ];

        run_suite(&args, tests);
    }
}
