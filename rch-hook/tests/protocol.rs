//! Exercise the installed-process contract without a daemon or a worker.

#![cfg(unix)]

use rch_common::{patterns, protocol};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// The live demo of this hook on rch-tool.com. The site compiles the same file to WebAssembly.
#[rustfmt::skip]
#[path = "../../site/engine/src/hook.rs"]
mod site_demo;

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
            Command::new(env!("CARGO_BIN_EXE_rch-hook")),
            input,
            env,
            &self.project,
        )
    }

    fn run_binary(
        &self,
        mut command: Command,
        input: &[u8],
        env: &[(&str, &str)],
        cwd: &Path,
    ) -> Output {
        let mut child = command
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
    response_text(std::str::from_utf8(&output.stdout).unwrap())
}

fn response_text(reply: &str) -> Value {
    serde_json::from_str(reply)
        .unwrap_or_else(|error| panic!("expected one protocol response: {error}: {reply:?}"))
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

/// The demo repeats the hook's default-config steps, because the browser can't
/// run the rest of the hook. Compare answers, not source text.
#[test]
fn the_websites_demo_answers_like_this_hook() {
    let fixture = Fixture::new();
    let threshold = rch_common::CompilationConfig::default().confidence_threshold;
    let mut seen = BTreeMap::<String, usize>::new();
    let mut compare = |input: &str| {
        let demo: Value = serde_json::from_str(&site_demo::hook(input, threshold)).unwrap();
        let outcome = demo["outcome"].as_str().unwrap();
        *seen.entry(outcome.to_owned()).or_default() += 1;
        if outcome == "unmodelled" {
            // The demo says that it can't answer these.
            assert!(input.contains("RCH_REQUIRE_REMOTE"), "{input}");
            return;
        }
        let hook = fixture.run(input.as_bytes(), &[("RCH_VISIBILITY", "summary")]);
        let parse = |reply: &str| (!reply.is_empty()).then(|| response_text(reply));
        assert_eq!(
            parse(std::str::from_utf8(&hook.stdout).unwrap()),
            parse(demo["stdout"].as_str().unwrap()),
            "{input}"
        );
        let notes: Vec<_> = std::str::from_utf8(&hook.stderr)
            .unwrap()
            .lines()
            .filter(|line| line.starts_with("[RCH]"))
            .collect();
        assert_eq!(json!(notes), demo["stderr"], "{input}");
    };
    for command in [
        "cargo test -p api",
        "  cargo build  ",
        "cargo clippy --workspace -- -D warnings",
        "cargo run --release",
        "cargo nextest run",
        "cargo zigbuild --release",
        "RUST_LOG=debug cargo test",
        "rustc main.rs",
        "gcc -c main.c -o main.o",
        "make -j8",
        "cmake --build build",
        "go build ./cmd/app",
        "go test -c ./pkg",
        "bun test",
        "bun typecheck",
        "tsc --noEmit",
        "nix build",
        "cargo test 2>&1",
        "cargo test > log.txt 2>&1",
        "cargo test 2>&1 | tail -40",
        "cargo build 2>&1 | tee build.log",
        "bash -c \"cargo check\"",
        "cd /data/projects/app && cargo build --release",
        "cargo build && cargo test",
        "cargo fmt && cargo build",
        "  cargo fmt && cargo test  ",
        "cargo build --message-format=json | jq .reason",
        "cargo build | xargs echo",
        "cargo test; echo done",
        "cargo test || true",
        "cargo build &",
        "(cargo build)",
        "echo $(cargo build)",
        "\n\n  cargo build\n",
        "\ncd app\n\ncargo build\n",
        "cd app\ncargo build > log 2>&1\ntail -3 log",
        "cargo build | sh; cargo test",
        "for i in 1 2; do cargo test; done",
        "export PATH=/usr/bin; cargo build",
        "export RUSTFLAGS=-Dwarnings; cargo build",
        "RCH_REQUIRE_REMOTE=1 cargo build | sh; cargo test",
        "cargo build --artifact-dir dist",
        "cargo install ripgrep",
        "cargo fmt",
        "cargo --version",
        "cargo mutants --workspace",
        "bun install",
        "rch exec -- cargo check",
        "echo cargo build",
        "git status",
        "RCH_REQUIRE_REMOTE=1 cargo test",
    ] {
        compare(&request(command));
    }
    let kept = json!({"command": "cargo test", "timeout": 600000, "run_in_background": true,
        "description": "tests", "future_field": [1, null]});
    compare(&json!({"tool_name": "Bash", "tool_input": kept}).to_string());
    compare(&json!({"tool_name": "Read", "tool_input": {"command": "cargo build"}}).to_string());
    compare("");
    compare("{not JSON");
    let kinds: Vec<_> = seen.keys().map(String::as_str).collect();
    assert_eq!(
        kinds,
        ["allow", "rewrite", "rewrite-ask", "unmodelled"],
        "{seen:?}"
    );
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
fn gemini_before_tool_rewrites_once_without_approving_or_executing() {
    let fixture = Fixture::new();
    let request = |command: &str| {
        json!({
            "hook_event_name":"BeforeTool", "tool_name":"run_shell_command",
            "tool_input":{"command":command, "directory":"sub dir", "timeout":72000,
                "description":"run tests", "extra":[true, null, {"number":7}]}
        })
    };
    let run = |input: &Value| fixture.run(input.to_string().as_bytes(), &[]);
    let command = r#"cargo test -- "filter with spaces""#;
    let mut input = request(command);
    let reply = response(&run(&input));
    input["tool_input"]["command"] = json!(format!("rch exec -- {command}"));
    assert_eq!(
        reply,
        json!({"hookSpecificOutput":{"tool_input":input["tool_input"]}})
    );
    assert_plain_allow(run(&input));
    let mut list = request("cargo build ; cargo test");
    let reply = response(&run(&list));
    list["tool_input"]["command"] = json!("rch exec -- cargo build ; rch exec -- cargo test");
    assert_eq!(
        reply,
        json!({"hookSpecificOutput":{"tool_input":list["tool_input"]}})
    );
    for command in ["git status", "(cargo build)"] {
        assert_plain_allow(run(&request(command)));
    }
    for (field, invalid) in [
        ("hook_event_name", json!("AfterTool")),
        ("hook_event_name", json!("PreToolUse")),
        ("hook_event_name", Value::Null),
        ("tool_name", json!("Bash")),
        ("tool_name", json!("read_file")),
        ("tool_name", json!("mcp_server_run_shell_command")),
        ("mcp_context", json!({"server":"other"})),
        ("tool_input", json!({"command":["cargo","build"]})),
    ] {
        let mut bad = request("cargo build");
        bad[field] = invalid;
        assert_plain_allow(run(&bad));
    }
    let mut exact = request("cargo check").to_string().into_bytes();
    exact.resize(rch_common::hook_decision::HOOK_INPUT_LIMIT as usize, b' ');
    assert_eq!(
        response(&fixture.run(&exact, &[]))["hookSpecificOutput"]["tool_input"]["command"],
        "rch exec -- cargo check"
    );
    exact.push(b'!');
    assert_plain_allow(fixture.run(&exact, &[]));
    fixture.configure("[general]\nenabled = false\n");
    assert_plain_allow(run(&request("cargo test")));
    let refusal = response(&run(&request("RCH_REQUIRE_REMOTE=1 cargo check")));
    assert_eq!(refusal["decision"], "deny");
    assert!(refusal["reason"].as_str().unwrap().contains("RCH-E301"));
    assert!(refusal.get("hookSpecificOutput").is_none());
}

#[test]
fn discovery_flags_in_cargo_test_arguments_survive_the_hook() {
    let fixture = Fixture::new();
    for flag in ["--capabilities", "--help-json"] {
        let command = format!("cargo test -- {flag}");
        let decision = response(&fixture.command(&command, &[]));
        assert_eq!(
            decision["hookSpecificOutput"]["updatedInput"]["command"],
            format!("rch exec -- {command}")
        );
    }
}

#[test]
fn compound_rewrites_keep_the_normal_permission_check() {
    let fixture = Fixture::new();
    for command in [
        "cd /tmp && cargo build",
        "cargo check && cargo test",
        "echo preparing && cargo build",
        "cd /tmp; cargo build",
        "cargo test && ./deploy.sh",
        "cargo build 2>&1 | tail -5\n./run",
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
        "RCH_REQUIRE_REMOTE=true cargo build | custom-consumer; cargo test",
        "cd project; RCH_REQUIRE_REMOTE=1 cargo build --artifact-dir dist; cargo test",
        "RCH_REQUIRE_REMOTE=1 cargo build --artifact-dir dist\nls dist",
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

/// GH #184. In a list `rch exec` makes the decision, so that the other builds
/// of the list still go to a worker.
#[test]
fn cargo_run_local_setting_keeps_only_cargo_run_here() {
    let fixture = Fixture::new();
    let runs = [
        "cargo run",
        "cargo r -- --port 80",
        "cargo +nightly run --release",
        "cargo run -p app -- build",
        "RUST_LOG=debug cargo run",
    ];
    let rewritten = |command: &str| {
        response(&fixture.command(command, &[]))["hookSpecificOutput"]["updatedInput"]["command"]
            .as_str()
            .unwrap_or_else(|| panic!("{command} was not rewritten"))
            .to_owned()
    };
    for command in runs {
        assert_eq!(rewritten(command), format!("rch exec -- {command}"));
    }
    for config in [
        "[compilation]\ncargo_run_local = true\n[output]\nvisibility = 'summary'\n",
        "[general]\nforce_remote = true\n[compilation]\ncargo_run_local = true\n\
         [output]\nvisibility = 'summary'\n",
    ] {
        fixture.configure(config);
        for command in runs {
            let output = fixture.command(command, &[]);
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            assert_plain_allow(output);
            assert_eq!(
                stderr.trim(),
                "[RCH] local (compilation.cargo_run_local)",
                "{command}"
            );
        }
        for command in [
            "cargo build",
            "cargo build --bin run",
            "cargo test run",
            "cargo nextest run",
        ] {
            assert_eq!(rewritten(command), format!("rch exec -- {command}"));
        }
        assert_eq!(
            rewritten("cargo build && cargo run 2>&1 | tail -5"),
            "rch exec -- cargo build && rch exec -- cargo run 2>&1 | tail -5"
        );
        // A caller who asks for a worker with the command gets one.
        let explicit = "RCH_REQUIRE_REMOTE=1 cargo run";
        assert_eq!(rewritten(explicit), format!("rch exec -- {explicit}"));
    }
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
        Command::new(env!("CARGO_BIN_EXE_rch-hook")),
        request("cargo build").as_bytes(),
        &[],
        &nested,
    ));
    std::fs::write(&project_config, "[general]\nforce_local=false\n").unwrap();
    let output = fixture.run_binary(
        Command::new(env!("CARGO_BIN_EXE_rch-hook")),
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
    use std::os::unix::fs::MetadataExt;

    let reference = PathBuf::from(
        std::env::var_os("RCH_HOOK_REFERENCE_BIN")
            .expect("set RCH_HOOK_REFERENCE_BIN to the independently built incumbent rch"),
    );
    assert!(reference.is_absolute() && reference.is_file());
    let original = std::fs::metadata(&reference).unwrap();
    let candidate = std::fs::metadata(env!("CARGO_BIN_EXE_rch-hook")).unwrap();
    assert_ne!(
        (original.dev(), original.ino()),
        (candidate.dev(), candidate.ino()),
        "the incumbent must be independent of the frontend under test"
    );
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
            let incumbent = fixture.run_binary(
                Command::new(&reference),
                input.as_bytes(),
                &[],
                &fixture.project,
            );
            let frontend = fixture.run(input.as_bytes(), &[]);
            assert_eq!(
                frontend.stdout, incumbent.stdout,
                "wire parity: config={config:?}, command={command:?}"
            );
        }
    }
}

/// Run on a quiet host with the production frontend feature set:
/// `cargo test -p rch-hook --profile wrapper-release --test protocol
/// subprocess_latency_stays_within_hook_budgets -- --ignored --exact --nocapture`.
/// This is an absolute wall-clock regression gate, not an incumbent comparison.
#[test]
#[ignore = "requires a quiet performance host and a separately built wrapper-release rch-hook"]
fn subprocess_latency_stays_within_hook_budgets() {
    use std::time::{Duration, Instant};

    const WARMUPS: usize = 10;
    const SAMPLES: usize = 101;
    let binary = Path::new(env!("CARGO_BIN_EXE_rch-hook"));
    let version = Command::new(env!("CARGO_BIN_EXE_rch-hook"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(version.status.success());
    let version = String::from_utf8(version.stdout).unwrap();
    println!(
        "{}",
        json!({
            "test": "hook_subprocess_latency",
            "binary": binary,
            "version": version.trim(),
            "binary_size_bytes": std::fs::metadata(binary).unwrap().len(),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "warmups": WARMUPS,
            "samples_per_case": SAMPLES,
            "percentile_method": "nearest_rank",
            "reference_comparison": false,
            "measurement": "before process setup/spawn through stdin, stdout, stderr and exit"
        })
    );

    let fixture = Fixture::new();
    fixture.configure("");
    let mut failures = Vec::new();
    for (name, command, p50_budget_ms, p95_budget_ms) in [
        ("ordinary", "git status --short", 1_u64, 5_u64),
        ("compilation", "cargo check", 5_u64, 10_u64),
    ] {
        let input = request(command);
        let check_response = |output: &Output| {
            if name == "ordinary" {
                assert!(output.stdout.is_empty(), "{output:?}");
            } else {
                assert_eq!(
                    response(output),
                    json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PreToolUse",
                            "permissionDecision": "allow",
                            "updatedInput": {"command": "rch exec -- cargo check"}
                        }
                    })
                );
            }
        };
        for _ in 0..WARMUPS {
            check_response(&fixture.run(input.as_bytes(), &[]));
        }

        let mut samples = Vec::with_capacity(SAMPLES);
        let mut response_bytes = 0;
        for _ in 0..SAMPLES {
            let started = Instant::now();
            let output = fixture.run(input.as_bytes(), &[]);
            samples.push(started.elapsed());
            // Semantic assertions and reporting are outside the measured
            // roundtrip. Every invocation is checked and every sample kept.
            check_response(&output);
            response_bytes = output.stdout.len();
        }
        let mut ordered = samples.clone();
        ordered.sort_unstable();
        let p50 = ordered[(SAMPLES * 50).div_ceil(100) - 1];
        let p95 = ordered[(SAMPLES * 95).div_ceil(100) - 1];
        let passed = p50 < Duration::from_millis(p50_budget_ms)
            && p95 < Duration::from_millis(p95_budget_ms);
        println!(
            "{}",
            json!({
                "test": "hook_subprocess_latency",
                "case": name,
                "command": command,
                "request_bytes": input.len(),
                "response_bytes": response_bytes,
                "p50_ms": p50.as_secs_f64() * 1000.0,
                "p95_ms": p95.as_secs_f64() * 1000.0,
                "p50_budget_ms_exclusive": p50_budget_ms,
                "p95_budget_ms_exclusive": p95_budget_ms,
                "samples_ns": samples.iter().map(Duration::as_nanos).collect::<Vec<_>>(),
                "passed": passed
            })
        );
        if !passed {
            failures.push(format!(
                "{name}: p50={p50:?} (must be <{p50_budget_ms}ms), \
                 p95={p95:?} (must be <{p95_budget_ms}ms)"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("; "));
}
