use std::process::{Command, Stdio};

use super::common::init_test_logging;

#[test]
fn test_hook_allows_non_compilation() {
    init_test_logging();
    crate::test_log!("TEST START: test_hook_allows_non_compilation");

    let mut child = Command::new(env!("CARGO_BIN_EXE_rch"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("Failed to start rch hook");

    let input = "{\"tool_name\":\"Bash\",\"tool_input\":{\"command\":\"ls\"}}\n";
    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().expect("Failed to open stdin");
        stdin
            .write_all(input.as_bytes())
            .expect("Failed to write hook input");
    }

    let output = child
        .wait_with_output()
        .expect("Failed to read hook output");
    assert!(output.status.success(), "Hook exited with failure");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.trim().is_empty(),
        "Expected empty output, got: {stdout}"
    );

    crate::test_log!("TEST PASS: test_hook_allows_non_compilation");
}

const JOB_RULES: &str = r#"
[jobs]
intercept_enabled = true
required_tools = ["rustc"]

[[jobs.rules]]
name = "mutation-gate"
argv_prefix = ["gate-fixture", "gate"]
required_flags = ["--mutation"]
result_dirs = ["reports/default"]
require_tools = ["gate-fixture"]
output_flag = "--output"
"#;

/// Exercise the real no-argument hook entry point, including its startup
/// passthrough. No gate executable or worker is installed: interception must
/// only return a rewrite, never run the workload during PreToolUse.
fn configured_hook(
    user_config: &str,
    project_config: Option<&str>,
    command: &str,
) -> std::process::Output {
    let input = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": {
            "command": command,
            "description": "Run the mutation gate",
            "timeout": 240000,
            "run_in_background": true
        }
    });
    configured_request(user_config, project_config, input.to_string().as_bytes())
}

fn configured_request(
    user_config: &str,
    project_config: Option<&str>,
    input: &[u8],
) -> std::process::Output {
    use std::io::Write;

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    let config_dir = home.join("config/rch");
    let project = dir.path().join("project");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::create_dir_all(project.join(".git")).unwrap();
    std::fs::create_dir_all(project.join("member")).unwrap();
    std::fs::write(config_dir.join("config.toml"), user_config).unwrap();
    if let Some(contents) = project_config {
        std::fs::create_dir_all(project.join(".rch")).unwrap();
        std::fs::write(project.join(".rch/config.toml"), contents).unwrap();
    }
    let mut child = Command::new(env!("CARGO_BIN_EXE_rch"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("RCH_CONFIG_DIR", &config_dir)
        .env("XDG_CONFIG_HOME", home.join("config"))
        .env("XDG_CACHE_HOME", home.join("cache"))
        .env("RCH_DISABLE_CONFIG_CACHE", "1")
        .env("RCH_DISABLE_DAEMON_AUTOSTART", "1")
        .current_dir(project.join("member"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn native hook");
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(input).unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "hook failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

#[cfg(unix)]
#[test]
fn gemini_before_tool_preserves_arguments_and_applies_project_policy() {
    use serde_json::{Value, json};
    let request = |command: &str| {
        json!({
            "hook_event_name":"BeforeTool", "tool_name":"run_shell_command",
            "tool_input":{"command":command, "directory":"sub dir", "timeout":72000,
                "description":"run tests", "extra":[true, null, {"number":7}]}
        })
    };
    let run = |input: &Value, project| {
        configured_request(JOB_RULES, project, input.to_string().as_bytes()).stdout
    };
    let command = r#"cargo test -- "filter with spaces""#;
    let mut input = request(command);
    let reply: Value = serde_json::from_slice(&run(&input, None)).unwrap();
    input["tool_input"]["command"] = json!(format!("rch exec -- {command}"));
    assert_eq!(
        reply,
        json!({"hookSpecificOutput":{"tool_input":input["tool_input"]}})
    );
    assert!(run(&input, None).is_empty());
    for pass in ["ls", "(cargo build)", "rch exec -- cargo check"] {
        assert!(run(&request(pass), None).is_empty());
    }
    // Each build in a shell list goes out; Gemini's other fields stay as sent.
    let mut list = request("cargo build ; cargo test");
    let reply: Value = serde_json::from_slice(&run(&list, None)).unwrap();
    list["tool_input"]["command"] = json!("rch exec -- cargo build ; rch exec -- cargo test");
    assert_eq!(
        reply,
        json!({"hookSpecificOutput":{"tool_input":list["tool_input"]}})
    );
    let disabled = Some("[general]\nenabled = false\n");
    assert!(run(&request("cargo test"), disabled).is_empty());
    let strict = run(&request("RCH_REQUIRE_REMOTE=1 cargo check"), disabled);
    let refused: Value = serde_json::from_slice(&strict).unwrap();
    assert_eq!(refused["decision"], "deny");
    assert!(refused["reason"].as_str().unwrap().contains("RCH-E301"));
    assert!(refused.get("hookSpecificOutput").is_none());
    let job = "gate-fixture gate --mutation --output 'reports/run with spaces' -- '' 'a;$HOME'";
    let changed: Value = serde_json::from_slice(&run(&request(job), None)).unwrap();
    let updated = &changed["hookSpecificOutput"]["tool_input"];
    let argv = shell_words::split(updated["command"].as_str().unwrap()).unwrap();
    assert_eq!(&argv[..3], ["rch", "exec", "--job"]);
    assert_eq!(&argv[6..], shell_words::split(job).unwrap().as_slice());
    assert_eq!(updated["extra"], input["tool_input"]["extra"]);
    assert!(run(&request(job), Some("[jobs]\nintercept_enabled = false")).is_empty());
    let mut exact = request("cargo check").to_string().into_bytes();
    exact.resize(rch_common::hook_decision::HOOK_INPUT_LIMIT as usize, b' ');
    assert!(!configured_request("", None, &exact).stdout.is_empty());
    exact.push(b'!');
    assert!(configured_request("", None, &exact).stdout.is_empty());
}

#[test]
fn configured_job_hook_rewrites_literal_argv_and_preserves_permission_and_tool_fields() {
    let command = "gate-fixture gate --mutation --output 'reports/run with spaces' -- '' 'a;$HOME'";
    let output = configured_hook(JOB_RULES, None, command);
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let hook = &response["hookSpecificOutput"];
    assert_eq!(hook["hookEventName"], "PreToolUse");
    assert!(
        hook.get("permissionDecision").is_none(),
        "a configured arbitrary command must retain normal tool permission checks"
    );
    let updated = &hook["updatedInput"];
    assert_eq!(updated["timeout"], 240000);
    assert_eq!(updated["run_in_background"], true);
    assert_eq!(updated["description"], "Run the mutation gate");
    let rewritten = updated["command"].as_str().unwrap();
    let argv = shell_words::split(rewritten).unwrap();
    assert_eq!(
        &argv[..6],
        [
            "rch",
            "exec",
            "--job",
            "--result-dir=reports/run with spaces",
            "--require-tool=gate-fixture",
            "--",
        ]
    );
    let original_argv = shell_words::split(command).unwrap();
    assert_eq!(&argv[6..], original_argv.as_slice());
}

#[test]
fn configured_job_hook_respects_default_off_and_project_local_policy() {
    let command = "gate-fixture gate --mutation";
    for (user, project) in [
        ("", None),
        (JOB_RULES, Some("[jobs]\nintercept_enabled = false\n")),
        (JOB_RULES, Some("[jobs]\nrules = []\n")),
        (JOB_RULES, Some("[general]\nenabled = false\n")),
        (JOB_RULES, Some("[general]\nforce_local = true\n")),
    ] {
        let output = configured_hook(user, project, command);
        assert!(
            output.stdout.is_empty(),
            "expected unchanged local command: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }

    // A repository can opt in even when its global config has no job section;
    // the same rule must be found from a nested member working directory.
    let output = configured_hook("", Some(JOB_RULES), command);
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        response["hookSpecificOutput"]["updatedInput"]["command"]
            .as_str()
            .unwrap()
            .starts_with("rch exec --job ")
    );
}

#[test]
fn configured_job_hook_declines_ambiguous_commands_and_output_escape() {
    for command in [
        "gate-fixture gate",
        "gate-fixture gate -- --mutation",
        "gate-fixture gate --mutation | tee report",
        "gate-fixture gate --mutation > report",
        "gate-fixture gate --mutation && echo done",
        "gate-fixture gate --mutation --output ../outside",
        "gate-fixture gate --mutation --output /tmp/outside",
        "gate-fixture gate --mutation --output",
        "gate-fixture gate --mutation --output one --output two",
        "gate-fixture gate --mutation --output \"$REPORT_DIR\"",
        "env MODE=test gate-fixture gate --mutation",
        "rch exec --job -- gate-fixture gate --mutation",
    ] {
        let output = configured_hook(JOB_RULES, None, command);
        assert!(
            output.stdout.is_empty(),
            "{command}: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}

#[test]
fn configured_job_hook_keeps_compilation_classification_precedence() {
    let config = r#"
[jobs]
intercept_enabled = true

[[jobs.rules]]
name = "broad-cargo"
argv_prefix = ["cargo"]
result_dirs = ["reports"]
"#;
    let output = configured_hook(config, None, "cargo build --release");
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        response["hookSpecificOutput"]["updatedInput"]["command"],
        "rch exec -- cargo build --release"
    );
}

#[cfg(unix)]
struct HookInstallFixture {
    root: tempfile::TempDir,
    rch: std::path::PathBuf,
    frontend: std::path::PathBuf,
    settings: std::path::PathBuf,
}

#[cfg(unix)]
impl HookInstallFixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let install = root.path().canonicalize().unwrap().join("install bin's");
        let home = root.path().join("home");
        std::fs::create_dir_all(&install).unwrap();
        std::fs::create_dir_all(home.join(".claude")).unwrap();
        let rch = install.join("rch");
        // Copied by a child process: if this process held the copy open for
        // writing, a sibling test's fork could keep that descriptor and running
        // the copy would fail with "Text file busy".
        let copied = Command::new("cp")
            .arg(env!("CARGO_BIN_EXE_rch"))
            .arg(&rch)
            .status()
            .unwrap();
        assert!(copied.success());
        Self {
            frontend: install.join("rch-hook"),
            settings: home.join(".claude/settings.json"),
            rch,
            root,
        }
    }

    fn frontend(&self, executable: bool) {
        use std::os::unix::fs::PermissionsExt;
        // Selection must not execute the frontend during configuration.
        std::fs::write(&self.frontend, "#!/bin/sh\nexit 75\n").unwrap();
        let mode = if executable { 0o755 } else { 0o644 };
        std::fs::set_permissions(&self.frontend, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn command(&self) -> Command {
        let root = self.root.path().canonicalize().unwrap();
        let home = root.join("home");
        let mut command = Command::new(&self.rch);
        command
            .env_clear()
            .env("HOME", &home)
            .env("CODEX_HOME", root.join("custom-user"))
            .env("PATH", "/usr/bin:/bin")
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("RCH_NO_SELF_HEALING", "1")
            .current_dir(root);
        command
    }

    fn output(&self, args: &[&str]) -> std::process::Output {
        self.command()
            .args(["--no-self-healing", "--json"])
            .args(args)
            .output()
            .unwrap()
    }

    fn run(&self, action: &str) -> serde_json::Value {
        let output = if action == "uninstall" {
            self.output(&["hook", action, "--yes"])
        } else {
            self.output(&["hook", action])
        };
        assert!(
            output.status.success(),
            "{action}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&std::fs::read(&self.settings).unwrap()).unwrap()
    }
}

#[cfg(unix)]
#[test]
fn lean_hook_install_migrates_plain_entries_preserves_other_hooks_and_uninstalls() {
    let fixture = HookInstallFixture::new();
    fixture.frontend(true);
    let original = serde_json::json!({
        "custom": {"retained": true},
        "hooks": {
            "PreToolUse": [{"matcher": "Bash", "hooks": [
                {"type": "command", "command": "search", "timeout": 4},
                {"type": "command", "command": "'/old install/rch'", "timeout": 7},
                {"type": "command", "command": "rch-wrapper --custom-operator-argument", "timeout": 9}
            ]}],
            "PostToolUse": [{"command": "rch"}]
        }
    });
    std::fs::write(&fixture.settings, original.to_string()).unwrap();
    let installed = fixture.run("install");
    let hooks = installed["hooks"]["PreToolUse"][0]["hooks"]
        .as_array()
        .unwrap();
    assert_eq!(hooks.len(), 3);
    assert_eq!(hooks[0], original["hooks"]["PreToolUse"][0]["hooks"][0]);
    assert_eq!(hooks[1]["timeout"], 7);
    assert_eq!(
        shell_words::split(hooks[1]["command"].as_str().unwrap()).unwrap(),
        [fixture.frontend.to_string_lossy().to_string()]
    );
    assert_eq!(hooks[2], original["hooks"]["PreToolUse"][0]["hooks"][2]);
    assert_eq!(installed["custom"], original["custom"]);
    assert_eq!(
        fixture.run("install"),
        installed,
        "installation must be idempotent"
    );
    let removed = fixture.run("uninstall");
    assert_eq!(
        removed["hooks"]["PreToolUse"][0]["hooks"],
        serde_json::json!([hooks[0], hooks[2]])
    );
    assert_eq!(
        removed["hooks"]["PostToolUse"],
        original["hooks"]["PostToolUse"]
    );
    assert_eq!(removed["custom"], original["custom"]);
}

#[cfg(unix)]
#[test]
fn hook_install_refuses_invalid_or_ambiguous_policy_through_every_cli() {
    let fixture = HookInstallFixture::new();
    fixture.frontend(true);
    let dir = fixture.settings.parent().unwrap();
    let cases: &[&[&str]] = &[
        &["hook", "install", "--dry-run"],
        &["hook", "install"],
        &["hook", "uninstall", "--yes"],
        &["agents", "install-hook", "claude-code", "--dry-run"],
        &["agents", "install-hook", "claude-code"],
        &["agents", "uninstall-hook", "claude-code", "--dry-run"],
        &["agents", "uninstall-hook", "claude-code"],
    ];
    assert!(fixture.output(cases[0]).status.success());
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), 0);
    for original in [
        r#"{"env":{"TOKEN":"private-example"},"permissions":["#,
        r#"{"permissions":{"allow":[]},"permissions":{"deny":[]}}"#,
        r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"command":"'/old install/rch'"},{"command":"rch --custom-operator-argument"}]}]}}"#,
    ] {
        std::fs::write(&fixture.settings, original).unwrap();
        for args in cases {
            let output = fixture.output(args);
            assert!(
                !output.status.success(),
                "{args:?} accepted ambiguous settings"
            );
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(report["error"]["code"], "RCH-E004", "{args:?}");
            assert_eq!(report["error"]["category"], "config");
            for bytes in [&output.stdout, &output.stderr] {
                assert!(!String::from_utf8_lossy(bytes).contains("private-example"));
            }
            assert_eq!(
                std::fs::read(&fixture.settings).unwrap(),
                original.as_bytes()
            );
            assert_eq!(std::fs::read_dir(dir).unwrap().count(), 1);
        }
    }
}

#[cfg(unix)]
#[test]
fn hook_shell_installer_uses_the_same_editor_even_without_jq() {
    let fixture = HookInstallFixture::new();
    fixture.frontend(true);
    let installer = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../install.sh");
    let invoke = |path: &std::path::Path| {
        Command::new("bash")
            .env_clear()
            .env("HOME", fixture.root.path().join("home"))
            .env("PATH", "/usr/bin:/bin")
            .env("RCH_INSTALLER_LIB", "1")
            .env("RCH_INSTALL_DIR", fixture.rch.parent().unwrap())
            .current_dir(fixture.root.path())
            .args([
                "-c",
                r#"source "$1"; PATH=$2; configure_claude_hook"#,
                "test",
            ])
            .arg(&installer)
            .arg(path)
            .output()
            .unwrap()
    };
    for path in [std::path::Path::new("/usr/bin:/bin"), fixture.root.path()] {
        std::fs::write(&fixture.settings, b"{").unwrap();
        assert!(!invoke(path).status.success());
        assert_eq!(std::fs::read(&fixture.settings).unwrap(), b"{");
        std::fs::write(
            &fixture.settings,
            br#"{"permissions":{"deny":["example"]}}"#,
        )
        .unwrap();
        assert!(invoke(path).status.success());
        let bytes = std::fs::read(&fixture.settings).unwrap();
        let saved: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(saved["permissions"]["deny"][0], "example");
        let cmd = saved["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert_eq!(
            shell_words::split(cmd).unwrap(),
            [fixture.frontend.to_string_lossy().to_string()]
        );
        assert!(invoke(path).status.success());
        assert_eq!(std::fs::read(&fixture.settings).unwrap(), bytes);
    }
}

// install.sh's Claude hook step against a stand-in `rch` (#180). The
// installer is served from main and can be newer than the release it
// installs: a release whose `hook install` has no `--dry-run` must skip the
// step without failing the install, and its older settings writer must never
// run. With the flag, the step previews first and writes only after a clean
// preview. The stand-in records every call; nothing real is touched.
// Help text shaped like the released 2.1.45 binary (no --dry-run).
#[cfg(unix)]
const HOOK_STEP_OLD_HELP: &str = "Install the Claude Code hook\n\n\
    Usage: rch hook install [OPTIONS]\n\n\
    Options:\n  \
    -v, --verbose          Enable verbose output\n      \
    --json             Output JSON\n      \
    --no-self-healing  Disable self-healing for this invocation\n  \
    -h, --help             Print help\n";
#[cfg(unix)]
const HOOK_STEP_SETTINGS: &[u8] = br#"{"permissions":{"deny":["example"]}}"#;
#[cfg(unix)]
const HOOK_STEP_HELP_CALL: &str = "--no-self-healing hook install --help";
#[cfg(unix)]
const HOOK_STEP_PREVIEW_CALL: &str = "--json --no-self-healing hook install --dry-run";
#[cfg(unix)]
const HOOK_STEP_WRITE_CALL: &str = "--json --no-self-healing hook install";

// Help text shaped like main (with --dry-run).
#[cfg(unix)]
fn hook_step_new_help() -> String {
    HOOK_STEP_OLD_HELP.replace(
        "  -h, --help",
        "      --dry-run          Validate and preview without writing files\n  -h, --help",
    )
}

#[cfg(unix)]
struct HookStepRun {
    succeeded: bool,
    output: String,
    calls: Vec<String>,
    settings_untouched: bool,
}

#[cfg(unix)]
fn run_installer_hook_step(help: &str, preview: u8, write: u8, with_binary: bool) -> HookStepRun {
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("bin");
    let home = root.path().join("home");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(home.join(".claude")).unwrap();
    let settings = home.join(".claude/settings.json");
    std::fs::write(&settings, HOOK_STEP_SETTINGS).unwrap();
    if with_binary {
        let stub = bin.join("rch");
        std::fs::write(
            &stub,
            "#!/bin/bash\n\
             printf '%s\\n' \"$*\" >> \"$RCH_TEST_CALLS\"\n\
             case \" $* \" in\n\
             *\" --help \"*) cat \"$RCH_TEST_HELP\"; exit 0 ;;\n\
             *\" --dry-run \"*) exit \"${RCH_TEST_PREVIEW_STATUS:-0}\" ;;\n\
             *\" hook install \"*) exit \"${RCH_TEST_WRITE_STATUS:-0}\" ;;\n\
             esac\n\
             exit 64\n",
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    let calls = root.path().join("calls.txt");
    let help_file = root.path().join("help.txt");
    std::fs::write(&help_file, help).unwrap();
    let installer = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../install.sh");
    let output = Command::new("bash")
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("RCH_INSTALLER_LIB", "1")
        .env("RCH_INSTALL_DIR", &bin)
        .env("RCH_TEST_CALLS", &calls)
        .env("RCH_TEST_HELP", &help_file)
        .env("RCH_TEST_PREVIEW_STATUS", preview.to_string())
        .env("RCH_TEST_WRITE_STATUS", write.to_string())
        .env("NO_COLOR", "1")
        .args([
            "-c",
            r#"source "$1"; USE_GUM=false; configure_claude_hook"#,
            "test",
        ])
        .arg(&installer)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    HookStepRun {
        succeeded: output.status.success(),
        output: format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ),
        calls: std::fs::read_to_string(&calls)
            .map(|text| text.lines().map(str::to_owned).collect())
            .unwrap_or_default(),
        settings_untouched: std::fs::read(&settings).unwrap() == HOOK_STEP_SETTINGS,
    }
}

#[cfg(unix)]
#[test]
fn installer_hook_step_skips_a_release_without_the_preview_and_succeeds() {
    let run = run_installer_hook_step(HOOK_STEP_OLD_HELP, 0, 0, true);
    assert!(run.succeeded, "{}", run.output);
    assert_eq!(run.calls, [HOOK_STEP_HELP_CALL]);
    assert!(
        run.output.contains("predates 'hook install --dry-run'"),
        "{}",
        run.output
    );
    assert!(
        run.output.contains("run 'rch hook install'"),
        "{}",
        run.output
    );
    assert!(run.settings_untouched);
}

#[cfg(unix)]
#[test]
fn installer_hook_step_writes_only_after_a_clean_preview() {
    let run = run_installer_hook_step(&hook_step_new_help(), 0, 0, true);
    assert!(run.succeeded, "{}", run.output);
    assert_eq!(
        run.calls,
        [
            HOOK_STEP_HELP_CALL,
            HOOK_STEP_PREVIEW_CALL,
            HOOK_STEP_WRITE_CALL
        ]
    );
}

#[cfg(unix)]
#[test]
fn installer_hook_step_failed_preview_stops_before_any_write() {
    let run = run_installer_hook_step(&hook_step_new_help(), 1, 0, true);
    assert!(!run.succeeded, "{}", run.output);
    assert_eq!(run.calls, [HOOK_STEP_HELP_CALL, HOOK_STEP_PREVIEW_CALL]);
    assert!(run.output.contains("the preview failed"), "{}", run.output);
}

#[cfg(unix)]
#[test]
fn installer_hook_step_failed_write_fails_the_step() {
    let run = run_installer_hook_step(&hook_step_new_help(), 0, 1, true);
    assert!(!run.succeeded, "{}", run.output);
    assert_eq!(
        run.calls,
        [
            HOOK_STEP_HELP_CALL,
            HOOK_STEP_PREVIEW_CALL,
            HOOK_STEP_WRITE_CALL
        ]
    );
}

#[cfg(unix)]
#[test]
fn installer_hook_step_fails_when_the_binary_prints_no_help() {
    let run = run_installer_hook_step("", 0, 0, true);
    assert!(!run.succeeded, "{}", run.output);
    assert_eq!(run.calls, [HOOK_STEP_HELP_CALL]);
    assert!(run.settings_untouched);
}

#[cfg(unix)]
#[test]
fn installer_hook_step_fails_without_a_binary() {
    let run = run_installer_hook_step(&hook_step_new_help(), 0, 0, false);
    assert!(!run.succeeded, "{}", run.output);
    assert!(run.calls.is_empty(), "{:?}", run.calls);
}

#[cfg(unix)]
#[test]
fn codex_hook_uses_the_selected_home_and_never_promises_host_trust() {
    let fixture = HookInstallFixture::new();
    fixture.frontend(true);
    let config = fixture.root.path().join("custom-user/config.toml");
    let run = |args: &[&str]| {
        let output = fixture.output(args);
        assert!(output.status.success(), "{args:?} failed");
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()["data"].clone()
    };
    run(&["agents", "install-hook", "codex", "--dry-run"]);
    assert!(!config.parent().unwrap().exists());
    run(&["agents", "install-hook", "codex"]);
    let bytes = std::fs::read_to_string(&config).unwrap();
    let doc: toml::Table = toml::from_str(&bytes).unwrap();
    let groups = doc["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["matcher"].as_str(), Some("^Bash$"));
    let handler = &groups[0]["hooks"][0];
    assert_eq!(handler["type"].as_str(), Some("command"));
    let cmd = handler["command"].as_str().unwrap();
    assert_eq!(
        shell_words::split(cmd).unwrap(),
        [fixture.frontend.to_string_lossy().to_string()]
    );
    assert!(doc["hooks"].get("state").is_none());
    let status = run(&["agents", "status", "codex"]);
    assert_eq!(status["hook_status"], "Configured (trust unverified)");
    assert_eq!(
        run(&["agents", "install-hook", "codex"])["result"],
        "Unchanged"
    );
    assert_eq!(std::fs::read_to_string(&config).unwrap(), bytes);
    run(&["agents", "uninstall-hook", "codex"]);
    assert!(
        !std::fs::read_to_string(&config)
            .unwrap()
            .contains("rch-hook")
    );
    assert!(!fixture.root.path().join("home/.codex/config.toml").exists());
}

#[cfg(unix)]
#[test]
fn hook_edits_explain_invalid_user_settings_without_disclosing_commands() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let fixture = HookInstallFixture::new();
    fixture.frontend(true);
    let root = fixture.root.path();
    let codex = root.join("custom-user/config.toml");
    let gemini = root.join("gemini/.gemini/settings.json");
    let group = "[[hooks.PreToolUse]]\nmatcher = '^Bash$'\n";
    let handler = "[[hooks.PreToolUse.hooks]]\ntype = 'command'\ncommand = 'rch-hook'\n";
    let duplicate = format!("{group}{handler}{handler}");
    for (agent, path, original, code, hint) in [
        (
            "codex",
            &codex,
            duplicate.as_str(),
            "RCH-E004",
            "hooks.json",
        ),
        (
            "codex",
            &codex,
            "[private-example",
            "RCH-E003",
            "config.toml",
        ),
        (
            "gemini",
            &gemini,
            r#"{"hooks":{"BeforeTool":[{"matcher":"^run_shell_command$","hooks":[{"type":"command","command":"rch-hook"},{"type":"command","command":"rch-hook"}]}]}}"#,
            "RCH-E004",
            "settings.json",
        ),
        (
            "gemini",
            &gemini,
            r#"{"private-example":"#,
            "RCH-E004",
            "JSON",
        ),
    ] {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, original).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640)).unwrap();
        let before = path.metadata().unwrap();
        for action in ["install-hook", "uninstall-hook"] {
            for dry_run in [true, false] {
                let mut cmd = fixture.command();
                cmd.env("GEMINI_CLI_HOME", root.join("gemini"))
                    .args(["--json", "agents", action, agent]);
                if dry_run {
                    cmd.arg("--dry-run");
                }
                let output = cmd.output().unwrap();
                assert!(!output.status.success(), "{agent} {action} {dry_run}");
                let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(report["error"]["code"], code, "{agent} {action} {dry_run}");
                assert_eq!(report["error"]["category"], "config");
                assert!(
                    report["error"]["remediation"][0]
                        .as_str()
                        .unwrap()
                        .contains(hint)
                );
                for bytes in [&output.stdout, &output.stderr] {
                    assert!(!String::from_utf8_lossy(bytes).contains("private-example"));
                }
                let after = path.metadata().unwrap();
                assert_eq!(after.ino(), before.ino());
                assert_eq!(after.mode(), before.mode());
                assert_eq!(after.modified().unwrap(), before.modified().unwrap());
                assert_eq!(std::fs::read(path).unwrap(), original.as_bytes());
            }
        }
    }
}

#[cfg(unix)]
#[test]
fn gemini_install_uses_its_own_home_and_status_does_not_assert_host_discovery() {
    use serde_json::{Value, json};
    let fixture = HookInstallFixture::new();
    fixture.frontend(true);
    let root = fixture.root.path().canonicalize().unwrap();
    let custom = root.join("custom-gemini");
    let file = custom.join(".gemini/settings.json");
    let run = |args: &[&str]| {
        let result = fixture
            .command()
            .env("GEMINI_CLI_HOME", &custom)
            .args(["--json", "agents"])
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success());
        serde_json::from_slice::<Value>(&result.stdout).unwrap()["data"].clone()
    };
    run(&["install-hook", "gemini", "--dry-run"]);
    assert!(!file.exists());
    assert_eq!(run(&["install-hook", "gemini"])["result"], "Changed");
    let installed = std::fs::read(&file).unwrap();
    let settings: Value = serde_json::from_slice(&installed).unwrap();
    let hook = &settings["hooks"]["BeforeTool"][0];
    assert_eq!(hook["matcher"], "^run_shell_command$");
    assert_eq!(hook["hooks"][0]["type"], "command");
    let command = hook["hooks"][0]["command"].as_str().unwrap();
    assert_eq!(
        shell_words::split(command).unwrap(),
        [fixture.frontend.to_str().unwrap()]
    );
    assert!(settings["hooks"].get("pre_tool_use").is_none());
    assert_eq!(run(&["install-hook", "gemini"])["result"], "Unchanged");
    let status = run(&["status", "gemini", "--verify"]);
    assert_eq!(status["hook_status"], "Configured (trust unverified)");
    assert_eq!(status["verification"]["discovery"], "unknown");
    assert_eq!(std::fs::read(&file).unwrap(), installed);
    let mut disabled = settings;
    disabled["hooksConfig"] = json!({"disabled":["rch"]});
    std::fs::write(&file, disabled.to_string()).unwrap();
    assert_eq!(run(&["status", "gemini"])["hook_status"], "Disabled");
    run(&["uninstall-hook", "gemini"]);
    let removed: Value = serde_json::from_slice(&std::fs::read(file).unwrap()).unwrap();
    assert_eq!(removed["hooks"]["BeforeTool"], json!([]));
    assert_eq!(removed["hooksConfig"], disabled["hooksConfig"]);
    assert!(!root.join("home/.gemini/settings.json").exists());
}

/// bd-eh0nw.33: one small case per settings file through the real program. The other hook in each has a name and
/// arguments close to RCH's. It is run afterwards with `sh -c`, and must get the arguments that it always got.
#[cfg(unix)]
#[test]
fn hook_edits_leave_a_similar_hook_in_place_and_able_to_run() {
    use serde_json::{Value, json};
    let fixture = HookInstallFixture::new();
    fixture.frontend(true);
    let root = fixture.root.path().canonicalize().unwrap();
    let helper = root.join("rch-hook-helper");
    let script = "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$HOME/argv\"\n";
    rch_common::testing::write_program(&helper, script, 0o755);
    let other = format!("'{}' --after rch-hook 'two words'", helper.display());
    let hooks =
        json!([{"type": "command", "command": other}, {"type": "command", "command": "rch"}]);
    let json_file = |event: &str, matcher: &str| {
        json!({"hooks": {event: [{"matcher": matcher, "hooks": hooks}]}}).to_string()
    };
    let handler = |command: &str| {
        let command = Value::from(command);
        format!("[[hooks.PreToolUse.hooks]]\ntype = \"command\"\ncommand = {command}\n")
    };
    let toml_file = format!(
        "[[hooks.PreToolUse]]\nmatcher = \"^Bash$\"\n{}{}",
        handler(&other),
        handler("rch")
    );
    for (agent, file, event, original) in [
        (
            "claude-code",
            "home/.claude/settings.json",
            "PreToolUse",
            json_file("PreToolUse", "Bash"),
        ),
        (
            "gemini",
            "gemini/.gemini/settings.json",
            "BeforeTool",
            json_file("BeforeTool", "^run_shell_command$"),
        ),
        ("codex", "codex-1/config.toml", "PreToolUse", toml_file),
        (
            "codex",
            "codex-2/hooks.json",
            "PreToolUse",
            json_file("PreToolUse", "^Bash$"),
        ),
    ] {
        let path = root.join(file);
        let folder = path.parent().unwrap();
        std::fs::create_dir_all(folder).unwrap();
        let command = |action: &str| {
            let mut command = fixture.command();
            command
                .env("CODEX_HOME", folder)
                .env("GEMINI_CLI_HOME", root.join("gemini"))
                .args(["--no-self-healing", "--json", "agents", action, agent])
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            command
        };
        let commands = || -> Vec<String> {
            let text = std::fs::read_to_string(&path).unwrap();
            let document: Value = if file.ends_with(".toml") {
                toml::from_str(&text).unwrap()
            } else {
                serde_json::from_str(&text).unwrap()
            };
            let handlers = document["hooks"][event][0]["hooks"].as_array().unwrap();
            let command = |handler: &Value| handler["command"].as_str().unwrap().to_owned();
            handlers.iter().map(command).collect()
        };

        let cut = &original[..original.len() - 2];
        std::fs::write(&path, cut).unwrap();
        for action in ["install-hook", "uninstall-hook"] {
            assert!(!command(action).status().unwrap().success(), "{file}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), cut, "{file}");
        }
        assert_eq!(folder.read_dir().unwrap().count(), 1, "{file}");

        // Installers that run at the same time either finish or refuse. None of them may undo another's edit.
        std::fs::write(&path, &original).unwrap();
        let running: Vec<_> = (0..6)
            .map(|_| command("install-hook").spawn().unwrap())
            .collect();
        let finished = running
            .into_iter()
            .map(|mut child| child.wait().unwrap().success())
            .filter(|success| *success)
            .count();
        assert!(finished > 0, "{file}: every installer refused");
        let installed = commands();
        assert_eq!(installed.len(), 2, "{file}: {installed:?}");
        assert_eq!(
            shell_words::split(&installed[1]).unwrap(),
            [fixture.frontend.to_string_lossy()],
            "{file}"
        );
        assert!(command("uninstall-hook").status().unwrap().success());
        assert_eq!(commands(), [other.as_str()], "{file}");

        for text in [&installed[0], &commands()[0]] {
            let ran = Command::new("sh")
                .args(["-c", text])
                .env("HOME", folder)
                .status()
                .unwrap();
            assert!(ran.success(), "{file}: {text}");
            assert_eq!(
                std::fs::read_to_string(folder.join("argv")).unwrap(),
                "--after\nrch-hook\ntwo words\n",
                "{file}"
            );
        }
    }
}

#[cfg(unix)]
#[test]
fn hook_discovery_is_explicit_redacted_and_consistent_across_formats() {
    use serde_json::{Value, json};
    use std::os::unix::fs::PermissionsExt;

    let fixture = HookInstallFixture::new();
    let root = fixture.root.path().canonicalize().unwrap();
    let home = root.join("private-location");
    std::fs::create_dir(&home).unwrap();
    let config = home.join("config.toml");
    let content = "[[hooks.PreToolUse]]\nmatcher = '^Bash$'\n\
                   [[hooks.PreToolUse.hooks]]\ntype = 'command'\ncommand = 'rch-hook'\n";
    std::fs::write(&config, content).unwrap();
    let init = json!({"id":1, "result":{
        "codexHome":home, "userAgent":"rch_discovery/0.179.0 (fixture)"
    }});
    let response = json!({"id":2,"result":{"data":[{
        "cwd": root, "errors":[], "warnings":[], "hooks":[{
            "key":format!("{}:pre_tool_use:0:0",config.display()),
            "source":"user","sourcePath":config,"isManaged":false,
            "eventName":"preToolUse","handlerType":"command","async":false,
            "command":"rch-hook","matcher":"^Bash$","enabled":false,"trustStatus":"untrusted"
        }]
    }]}});
    let program = root.join("codex");
    let script = format!(
        r#"#!/bin/sh
set -eu
printf '%s\n' "$*" >> calls
test "$1" = app-server
test "$CODEX_HOME" = {}
printf '%s\n' 'private-diagnostic' >&2
read -r request
printf '%s\n' {}
read -r ready
read -r list
printf '%s\n' "$request" "$ready" "$list" >> requests
printf '%s\n' '{{"method":"notice","params":"private-diagnostic"}}'
printf '%s\n' {}
"#,
        shell_words::quote(home.to_str().unwrap()),
        shell_words::quote(&init.to_string()),
        shell_words::quote(&response.to_string())
    );
    std::fs::write(&program, script).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
    let run = |args: &[&str]| {
        let result = fixture
            .command()
            .env("PATH", &root)
            .env("CODEX_HOME", &home)
            .env("NO_COLOR", "1")
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success(), "failed {args:?}");
        let stdout = String::from_utf8(result.stdout).unwrap();
        for output in [&stdout, &String::from_utf8(result.stderr).unwrap()] {
            assert!(!output.contains("private-diagnostic"));
            if args.contains(&"--verify") {
                assert!(!output.contains("private-location"));
            }
        }
        stdout
    };
    let calls = root.join("calls");
    run(&["--json", "agents", "list", "--all"]);
    run(&["--json", "hook", "status"]);
    let quiet = run(&["--json", "agents", "status", "codex"]);
    let quiet: Value = serde_json::from_str(&quiet).unwrap();
    assert_eq!(quiet["data"]["verification"]["discovery"], "unknown");
    assert!(quiet["data"]["verification"]["matched_count"].is_null());
    assert!(!calls.exists());
    let json = run(&["--json", "agents", "status", "codex", "--verify"]);
    let doc: Value = serde_json::from_str(&json).unwrap();
    let facts = &doc["data"]["verification"];
    assert_eq!(facts["discovery"], "discovered");
    assert_eq!(facts["matched_count"], 1);
    assert_eq!(facts["execution"], "unknown");
    assert_eq!(facts["matches"][0]["enabled"], false);
    assert_eq!(facts["matches"][0]["authorization"], "untrusted");
    let schema = run(&["--schema", "agents", "status"]);
    let schema = serde_json::from_str(&schema).unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    assert!(validator.is_valid(&doc));
    let mut invalid = doc.clone();
    invalid["data"]["verification"]["execution"] = json!("verified");
    assert!(!validator.is_valid(&invalid));
    let toon = run(&["--format=toon", "agents", "status", "codex", "--verify"]);
    let decoded: Value = serde_json::from_str(&toon_rust::toon_to_json(&toon).unwrap()).unwrap();
    let reported = &decoded["data"]["verification"];
    assert_eq!(reported["matches"], facts["matches"]);
    assert_eq!(reported["discovery"], facts["discovery"]);
    assert_eq!(reported["execution"], facts["execution"]);
    let human = run(&["agents", "status", "codex", "--verify"]);
    for token in [
        "config.toml",
        "Bash",
        "disabled",
        "untrusted",
        "Execution unknown",
    ] {
        assert!(human.contains(token), "{human}");
    }
    assert_eq!(
        std::fs::read_to_string(calls).unwrap(),
        "app-server --listen stdio://\n".repeat(3)
    );
    let requests = std::fs::read_to_string(root.join("requests")).unwrap();
    let messages: Vec<Value> = requests
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(messages.len(), 9);
    for session in messages.as_chunks::<3>().0 {
        assert_eq!(session[0]["method"], "initialize");
        assert_eq!(session[1]["method"], "initialized");
        assert_eq!(session[2]["method"], "hooks/list");
        assert_eq!(session[2]["params"]["cwds"], json!([root]));
    }
    assert_eq!(std::fs::read_to_string(config).unwrap(), content);
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires codex-cli 0.179.0 on PATH"]
async fn codex_hook_client_discovers_the_installed_command_without_approval() {
    check_codex_hook_client("0.179.0").await;
}

#[cfg(unix)]
#[tokio::test]
#[ignore = "requires codex-cli 0.180.0 on PATH"]
async fn codex_hook_client_0_180_0_discovers_the_installed_command_without_approval() {
    check_codex_hook_client("0.180.0").await;
}

#[cfg(unix)]
async fn check_codex_hook_client(expected_version: &str) {
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    async fn discover(fixture: &HookInstallFixture, expected_version: &str) -> Vec<Value> {
        let cwd = fixture.root.path().canonicalize().unwrap();
        let mut child = tokio::process::Command::new("codex")
            .args(["app-server", "--listen", "stdio://"])
            .current_dir(&cwd)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", cwd.join("home"))
            .env("CODEX_HOME", cwd.join("custom-user"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap().take(262_144)).lines();
        let initialize = json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "clientInfo": {"name": "rch_discovery", "title": "RCH discovery", "version": "0.1.0"},
                "capabilities": {"experimentalApi": true}
            }
        });
        input
            .write_all(format!("{initialize}\n").as_bytes())
            .await
            .unwrap();
        let mut initialized = false;
        loop {
            let line = lines
                .next_line()
                .await
                .unwrap()
                .expect("Codex discovery ended without a complete hooks/list reply");
            let message: Value = serde_json::from_str(&line).unwrap();
            if message["id"] == 1 {
                assert!(!initialized);
                assert!(
                    message["result"]["userAgent"]
                        .as_str()
                        .unwrap()
                        .starts_with(&format!("rch_discovery/{expected_version} "))
                );
                initialized = true;
                let ready = json!({"jsonrpc":"2.0","method":"initialized","params":{}});
                let list =
                    json!({"jsonrpc":"2.0","id":2,"method":"hooks/list","params":{"cwds":[cwd]}});
                input
                    .write_all(format!("{ready}\n{list}\n").as_bytes())
                    .await
                    .unwrap();
            } else if message["id"] == 2 {
                assert!(initialized);
                let rows = message["result"]["data"].as_array().unwrap();
                assert_eq!(rows.len(), 1);
                assert_eq!(rows[0]["cwd"], json!(cwd));
                assert_eq!(rows[0]["errors"], json!([]));
                assert_eq!(rows[0]["warnings"], json!([]));
                drop(input);
                assert!(child.wait().await.unwrap().success());
                return rows[0]["hooks"].as_array().unwrap().clone();
            }
        }
    }

    let fixture = HookInstallFixture::new();
    fixture.frontend(true);
    let root = fixture.root.path().canonicalize().unwrap();
    let config = root.join("custom-user/config.toml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    let inspect = |home: &std::path::Path| {
        let output = fixture
            .command()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("CODEX_HOME", home)
            .args(["--json", "agents", "status", "codex", "--verify"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let report = serde_json::from_slice::<Value>(&output.stdout).unwrap();
        let verification = &report["data"]["verification"];
        assert_eq!(verification["client_version"], expected_version);
        verification.clone()
    };
    let command = shell_words::quote(fixture.frontend.to_str().unwrap()).into_owned();
    let old = format!(
        "[hooks]\npre_tool_use = {}\n",
        toml::Value::String(command.clone())
    );
    std::fs::write(&config, &old).unwrap();
    let budget = std::time::Duration::from_secs(2);
    let before = tokio::time::timeout(budget, discover(&fixture, expected_version))
        .await
        .unwrap();
    assert!(before.is_empty());
    let user = config.parent().unwrap();
    assert_eq!(inspect(user)["discovery"], "absent");
    assert_eq!(std::fs::read_to_string(&config).unwrap(), old);
    let install = fixture.output(&["agents", "install-hook", "codex"]);
    assert!(install.status.success());
    let installed = std::fs::read(&config).unwrap();
    let after = tokio::time::timeout(budget, discover(&fixture, expected_version))
        .await
        .unwrap();
    assert_eq!(after.len(), 1);
    let hook = &after[0];
    assert_eq!(hook["sourcePath"], json!(config));
    assert_eq!(hook["source"], "user");
    assert_eq!(hook["eventName"], "preToolUse");
    assert_eq!(hook["matcher"], "^Bash$");
    assert_eq!(hook["handlerType"], "command");
    assert_eq!(hook["command"], command);
    assert_eq!(hook["enabled"], true);
    assert_eq!(hook["trustStatus"], "untrusted");
    let facts = inspect(user);
    assert_eq!(facts["matched_count"], 1);
    assert_eq!(facts["matches"][0]["authorization"], hook["trustStatus"]);
    assert_eq!(facts["matches"][0]["enabled"], hook["enabled"]);
    assert_eq!(facts["execution"], "unknown");

    // Same HOME, command and project. Only CODEX_HOME varies. Keep the
    // working installation in place to catch accidental fallback to it.
    let nested = format!(
        "[[hooks.PreToolUse]]\nmatcher = '^Bash$'\n\
         [[hooks.PreToolUse.hooks]]\ntype = 'command'\ncommand = {}\n",
        toml::Value::String(command)
    );
    let (_, second) = nested.split_once("[[hooks.PreToolUse.hooks]]").unwrap();
    for (name, contents, count) in [
        ("old", old, 0),
        (
            "two-handlers",
            format!("{nested}[[hooks.PreToolUse.hooks]]{second}"),
            2,
        ),
        ("single", nested.clone(), 1),
        ("double", nested.repeat(2), 2),
        ("empty", String::new(), 0),
        (
            "disabled",
            format!("[features]\nhooks = false\n{nested}"),
            0,
        ),
    ] {
        let home = root.join(name);
        std::fs::create_dir(&home).unwrap();
        let file = home.join("config.toml");
        if !contents.is_empty() {
            std::fs::write(&file, &contents).unwrap();
        }
        let facts = inspect(&home);
        assert_eq!(facts["matched_count"], count, "{name}");
        let matches = facts["matches"].as_array().unwrap();
        assert_eq!(matches.len(), count);
        for observed in matches {
            assert_eq!(observed["source"], "config.toml");
            assert_eq!(observed["scope"], "Bash");
            assert_eq!(observed["authorization"], "untrusted");
        }
        if contents.is_empty() {
            assert!(!file.exists());
        } else {
            assert_eq!(std::fs::read_to_string(file).unwrap(), contents);
        }
        assert!(!home.join("hooks.json").exists());
    }
    assert_eq!(std::fs::read(&config).unwrap(), installed);
    assert!(!root.join("home/.codex/config.toml").exists());
    assert!(!root.join(".codex/config.toml").exists());
}

#[cfg(unix)]
#[test]
fn lean_hook_install_repairs_a_default_frontend_when_its_sibling_is_not_executable() {
    let fixture = HookInstallFixture::new();
    fixture.frontend(false);
    std::fs::write(
        &fixture.settings,
        serde_json::json!({
            "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
                {"type": "command", "command": "rch-hook"}
            ]}]}
        })
        .to_string(),
    )
    .unwrap();
    let installed = fixture.run("install");
    let command = installed["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap();
    assert_eq!(
        shell_words::split(command).unwrap(),
        [fixture.rch.to_string_lossy().to_string()]
    );
}

#[cfg(unix)]
#[test]
fn lean_hook_install_migrates_existing_alternate_claude_settings_in_place() {
    for relative in [
        ".config/claude/settings.json",
        "Library/Application Support/Claude/settings.json",
    ] {
        let mut fixture = HookInstallFixture::new();
        let default_settings = fixture.settings.clone();
        fixture.settings = fixture.root.path().join("home").join(relative);
        std::fs::create_dir_all(fixture.settings.parent().unwrap()).unwrap();
        fixture.frontend(true);
        let original = serde_json::json!({
            "other_setting": ["keep", 17],
            "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [
                {"type": "command", "command": "search", "timeout": 3},
                {"type": "command", "command": "'/older installation/rch'", "timeout": 11}
            ]}]}
        });
        std::fs::write(&fixture.settings, original.to_string()).unwrap();
        let installed = fixture.run("install");
        assert!(
            !default_settings.exists(),
            "must not strand settings at {relative}"
        );
        assert_eq!(installed["other_setting"], original["other_setting"]);
        let hooks = &installed["hooks"]["PreToolUse"][0]["hooks"];
        assert_eq!(hooks[0], original["hooks"]["PreToolUse"][0]["hooks"][0]);
        assert_eq!(hooks[1]["timeout"], 11);
        assert_eq!(
            shell_words::split(hooks[1]["command"].as_str().unwrap()).unwrap(),
            [fixture.frontend.to_string_lossy().to_string()]
        );
        assert_eq!(fixture.run("install"), installed);
    }
}
