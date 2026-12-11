//! Exercise the installed-process contract without a daemon or a worker.

#![cfg(unix)]

use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Fixture {
    root: PathBuf,
    config: PathBuf,
    project: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap().keep();
        let config = root.join("user-config");
        let project = root.join("project");
        for directory in [&config, &project, &root.join("cache"), &root.join("state")] {
            std::fs::create_dir_all(directory).unwrap();
        }
        Self {
            root,
            config,
            project,
        }
    }

    fn configure(&self, value: &str) {
        std::fs::write(self.config.join("config.toml"), value).unwrap();
    }

    fn run(&self, input: &[u8], env: &[(&str, &str)]) -> Output {
        self.run_binary(
            Path::new(env!("CARGO_BIN_EXE_rch-hook")),
            input,
            env,
            &self.project,
        )
    }

    fn run_binary(&self, binary: &Path, input: &[u8], env: &[(&str, &str)], cwd: &Path) -> Output {
        let mut child = Command::new(binary)
            .current_dir(cwd)
            .env_clear()
            // No executable can be found through PATH. Hook decisions must
            // still complete: neither requested jobs nor a second CLI runs.
            .env("PATH", self.root.join("no-executables"))
            .env("HOME", &self.root)
            .env("RCH_CONFIG_DIR", &self.config)
            .env("XDG_CACHE_HOME", self.root.join("cache"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("XDG_RUNTIME_DIR", self.root.join("runtime"))
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Err(error) = child.stdin.take().unwrap().write_all(input) {
            assert!(
                input.len() > rch_common::hook_decision::HOOK_INPUT_LIMIT as usize
                    && error.kind() == std::io::ErrorKind::BrokenPipe,
                "stdin was closed before the bounded request was read: {error}"
            );
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success(),
            "hook must finish successfully: {:?}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    fn command(&self, command: &str, env: &[(&str, &str)]) -> Output {
        self.run(request(command).as_bytes(), env)
    }
}

fn request(command: &str) -> String {
    json!({
        "tool_name": "Bash",
        "tool_input": { "command": command },
        "session_id": "hook-subprocess-contract",
        "hook_event_name": "PreToolUse"
    })
    .to_string()
}

fn response(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("expected one protocol response: {error}: {output:?}"))
}

fn assert_plain_allow(output: Output) {
    assert!(output.stdout.is_empty(), "{output:?}");
}

fn assert_strict_denial(output: Output) {
    let value = response(&output);
    assert_eq!(value["hookSpecificOutput"]["permissionDecision"], "deny");
    assert!(
        value["hookSpecificOutput"]["permissionDecisionReason"]
            .as_str()
            .unwrap()
            .contains("RCH-E301")
    );
    assert!(value["hookSpecificOutput"].get("updatedInput").is_none());
}

#[test]
fn ordinary_and_invalid_input_allow_without_executing_anything() {
    let fixture = Fixture::new();
    for command in [
        "git status --short",
        "ls -la",
        "cd /tmp && ls",
        "echo cargo build",
        "printf '%s' 'RCH_REQUIRE_REMOTE=1 cargo build'",
        "rch exec -- cargo check",
    ] {
        assert_plain_allow(fixture.command(command, &[]));
    }
    for input in [b"".as_slice(), b" \n\t", b"{not JSON", b"\xff\xfe"] {
        assert_plain_allow(fixture.run(input, &[]));
    }
    assert_plain_allow(fixture.run(
        br#"{"tool_name":"Read","tool_input":{"command":"cargo build"}}"#,
        &[],
    ));
}

#[test]
fn compilation_rewrite_preserves_all_tool_input_fields_and_literal_command() {
    let fixture = Fixture::new();
    let original = json!({
        "command": "  cargo test -- --exact 'name with spaces'  ",
        "timeout": 600000,
        "run_in_background": true,
        "description": "long test suite",
        "future_field": {"opaque": [1, "unchanged", false]}
    });
    let input = json!({"tool_name": "Bash", "tool_input": original}).to_string();
    let output = response(&fixture.run(input.as_bytes(), &[]));
    let decision = &output["hookSpecificOutput"];
    assert_eq!(decision["hookEventName"], "PreToolUse");
    assert_eq!(decision["permissionDecision"], "allow");
    let mut expected = original;
    expected["command"] = json!("rch exec --   cargo test -- --exact 'name with spaces'  ");
    assert_eq!(decision["updatedInput"], expected);
}

#[test]
fn compound_rewrites_keep_the_normal_permission_check() {
    let fixture = Fixture::new();
    for command in [
        "cd /tmp && cargo build",
        "cargo check && cargo test",
        "echo preparing && cargo build",
    ] {
        let output = response(&fixture.command(command, &[]));
        let decision = &output["hookSpecificOutput"];
        assert!(
            decision.get("permissionDecision").is_none(),
            "{command}: {output}"
        );
        assert!(
            decision["updatedInput"]["command"]
                .as_str()
                .unwrap()
                .contains("rch exec -- cargo")
        );
    }
}

#[test]
fn inline_strict_policy_survives_local_config_errors_and_unsupported_structure() {
    let fixture = Fixture::new();
    for config in [
        "[general]\nenabled = false\n",
        "[general]\nforce_local = true\n",
        "[general]\nforce_local = true\nforce_remote = true\n",
        "[execution]\nallowlist = ['go']\n",
        "[compilation]\nconfidence_threshold = 1.01\n",
        "[invalid TOML",
    ] {
        fixture.configure(config);
        assert_plain_allow(fixture.command("cargo build", &[]));
        assert_strict_denial(fixture.command("RCH_REQUIRE_REMOTE=yes cargo build", &[]));
    }
    fixture.configure("");
    for command in [
        "RCH_REQUIRE_REMOTE=1 cargo build --artifact-dir dist",
        "cd project && RCH_REQUIRE_REMOTE='yes' cargo build --out-dir=dist",
        "env RCH_REQUIRE_REMOTE=ON cargo build --artifact-dir dist && cargo test",
        "RCH_REQUIRE_REMOTE=true cargo build | custom-consumer",
    ] {
        assert_strict_denial(fixture.command(command, &[]));
    }
    for command in [
        "RCH_REQUIRE_REMOTE=0 cargo build --artifact-dir dist",
        "RCH_REQUIRE_REMOTE=1 rch exec -- cargo check",
        "echo RCH_REQUIRE_REMOTE=1 cargo build",
    ] {
        assert_plain_allow(fixture.command(command, &[]));
    }
    // The established classifier deliberately supports a benign local sink.
    // Strict remote keeps the build offloaded while preserving the pipeline's
    // ordinary permission checks; it must not become an unconditional denial.
    let supported =
        response(&fixture.command("RCH_REQUIRE_REMOTE=true cargo build | tee build.log", &[]));
    let decision = &supported["hookSpecificOutput"];
    assert!(decision.get("permissionDecision").is_none());
    let rewritten = decision["updatedInput"]["command"].as_str().unwrap();
    assert!(rewritten.contains("rch exec -- RCH_REQUIRE_REMOTE=true cargo build"));
    assert!(rewritten.ends_with("| tee build.log"));
}

const JOB_CONFIG: &str = r#"
[jobs]
intercept_enabled = true
[[jobs.rules]]
name = "mutants"
argv_prefix = ["cargo", "mutants"]
required_flags = ["--workspace"]
result_dirs = ["mutants.out"]
fresh_result_dirs = true
require_tools = ["cargo-mutants"]
output_flag = "--output"
"#;

#[test]
fn configured_jobs_preserve_literal_argv_fresh_results_and_permission_checks() {
    let fixture = Fixture::new();
    fixture.configure(JOB_CONFIG);
    let command = "cargo mutants --workspace --output 'reports/current run' -- --fresh-result-dirs 'literal$HOME' ''";
    let original = json!({
        "command": command, "timeout": 480000, "run_in_background": true,
        "future_job_field": ["unchanged", 7]
    });
    let input = json!({"tool_name": "Bash", "tool_input": original}).to_string();
    let output = response(&fixture.run(input.as_bytes(), &[]));
    let decision = &output["hookSpecificOutput"];
    assert!(decision.get("permissionDecision").is_none());
    for field in ["timeout", "run_in_background", "future_job_field"] {
        assert_eq!(decision["updatedInput"][field], original[field]);
    }
    let argv = shell_words::split(decision["updatedInput"]["command"].as_str().unwrap()).unwrap();
    assert_eq!(
        &argv[..6],
        [
            "rch",
            "exec",
            "--job",
            "--result-dir=reports/current run",
            "--fresh-result-dirs",
            "--require-tool=cargo-mutants"
        ]
    );
    assert_eq!(argv[6], "--");
    assert_eq!(argv[7..], shell_words::split(command).unwrap());
    for command in [
        "cargo mutants", // required flag absent
        "cargo mutants --workspace --output=../outside",
        "cargo mutants --workspace --output=.git",
        "cargo mutants --workspace && echo done",
    ] {
        assert_plain_allow(fixture.command(command, &[]));
    }
    // Ordinary compilations keep precedence over arbitrary command rules.
    let compiled = response(&fixture.command("cargo build", &[]));
    assert_eq!(
        compiled["hookSpecificOutput"]["permissionDecision"],
        "allow"
    );
    assert_eq!(
        compiled["hookSpecificOutput"]["updatedInput"]["command"],
        "rch exec -- cargo build"
    );
}

#[test]
fn config_cache_observes_new_rules_project_scope_and_runtime_overrides() {
    let fixture = Fixture::new();
    let job = "cargo mutants --workspace";
    assert_plain_allow(fixture.command(job, &[]));
    fixture.configure(JOB_CONFIG);
    assert!(
        !fixture.command(job, &[]).stdout.is_empty(),
        "new rule must invalidate cached defaults"
    );
    assert_plain_allow(fixture.command(job, &[("RCH_ENABLED", "false")]));
    assert!(
        !fixture
            .command(job, &[("RCH_ENABLED", "true")])
            .stdout
            .is_empty()
    );

    std::fs::create_dir_all(fixture.project.join(".git")).unwrap();
    std::fs::create_dir_all(fixture.project.join(".rch")).unwrap();
    let nested = fixture.project.join("crates/inner");
    std::fs::create_dir_all(&nested).unwrap();
    let project_config = fixture.project.join(".rch/config.toml");
    std::fs::write(&project_config, "[general]\nforce_local=true\n").unwrap();
    assert_plain_allow(fixture.run_binary(
        Path::new(env!("CARGO_BIN_EXE_rch-hook")),
        request("cargo build").as_bytes(),
        &[],
        &nested,
    ));
    std::fs::write(&project_config, "[general]\nforce_local=false\n").unwrap();
    let output = fixture.run_binary(
        Path::new(env!("CARGO_BIN_EXE_rch-hook")),
        request("cargo build").as_bytes(),
        &[],
        &nested,
    );
    assert_eq!(
        response(&output)["hookSpecificOutput"]["permissionDecision"],
        "allow"
    );
}

#[test]
fn version_reports_shared_source_provenance_without_reading_stdin() {
    let output = Command::new(env!("CARGO_BIN_EXE_rch-hook"))
        .arg("--version")
        .stdin(Stdio::piped())
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap(),
        format!("rch-hook {}\n", rch_common::build_version_value())
    );
}

#[test]
fn truncated_and_oversized_requests_stay_bounded_and_fail_open() {
    let fixture = Fixture::new();
    assert_plain_allow(fixture.run(
        br#"{"tool_name":"Bash","tool_input":{"command":"RCH_REQUIRE_REMOTE=1 cargo build"}"#,
        &[],
    ));
    let mut oversized = vec![b' '; rch_common::hook_decision::HOOK_INPUT_LIMIT as usize];
    oversized.extend_from_slice(request("RCH_REQUIRE_REMOTE=1 cargo build").as_bytes());
    assert_plain_allow(fixture.run(&oversized, &[]));
}

#[test]
fn dedicated_frontend_rejects_cli_arguments_without_reading_hook_input() {
    let output = Command::new(env!("CARGO_BIN_EXE_rch-hook"))
        .args(["exec", "--", "cargo", "build"])
        .stdin(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("JSON request on stdin"));
}

/// The release gate supplies an independently built pre-change CLI. Compare
/// both real executables in this invocation; never substitute a model of the
/// old policy or treat a missing baseline as qualified evidence.
#[test]
#[ignore = "requires RCH_HOOK_REFERENCE_BIN pointing to an immutable incumbent rch binary"]
fn incumbent_and_frontend_have_identical_wire_decisions() {
    let reference = PathBuf::from(
        std::env::var_os("RCH_HOOK_REFERENCE_BIN")
            .expect("set RCH_HOOK_REFERENCE_BIN to the independently built incumbent rch"),
    );
    assert!(reference.is_absolute() && reference.is_file());
    let fixture = Fixture::new();
    for config in [
        "",
        JOB_CONFIG,
        "[general]\nenabled=false\n",
        "[general]\nforce_local=true\n",
        "[execution]\nallowlist=['go']\n",
        "[invalid TOML",
    ] {
        fixture.configure(config);
        for command in [
            "git status --short",
            "echo cargo build",
            "cargo check",
            "cargo test -- --exact 'two words'",
            "cd /tmp && cargo build",
            "cargo check && cargo test",
            "cargo build | tee output.log",
            "RCH_REQUIRE_REMOTE=yes cargo build",
            "env RCH_REQUIRE_REMOTE=ON cargo build --artifact-dir dist && cargo test",
            "cargo mutants --workspace --output 'reports/current run' -- 'literal$HOME' ''",
            "cargo mutants --workspace --output=.git",
            "go test ./...",
            "bun test",
            "npm run build",
        ] {
            let input = request(command);
            let incumbent = fixture.run_binary(&reference, input.as_bytes(), &[], &fixture.project);
            let frontend = fixture.run(input.as_bytes(), &[]);
            assert_eq!(
                frontend.stdout, incumbent.stdout,
                "wire parity: config={config:?}, command={command:?}"
            );
        }
    }
}
