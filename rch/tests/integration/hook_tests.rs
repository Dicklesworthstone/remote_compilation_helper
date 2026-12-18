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
    let input = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": {
            "command": command,
            "description": "Run the mutation gate",
            "timeout": 240000,
            "run_in_background": true
        }
    });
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
    stdin.write_all(input.to_string().as_bytes()).unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "hook failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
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

    fn output(&self, args: &[&str]) -> std::process::Output {
        let home = self.root.path().join("home");
        let mut command = Command::new(&self.rch);
        command
            .env_clear()
            .env("HOME", &home)
            .env("CODEX_HOME", self.root.path().join("custom-user"))
            .env("PATH", "/usr/bin:/bin")
            .env("XDG_CONFIG_HOME", home.join("config"))
            .env("XDG_CACHE_HOME", home.join("cache"))
            .env("RCH_NO_SELF_HEALING", "1")
            .current_dir(self.root.path())
            .args(["--json", "--no-self-healing"])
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
#[tokio::test]
#[ignore = "requires codex-cli 0.179.0 on PATH"]
async fn codex_hook_client_discovers_the_installed_command_without_approval() {
    use serde_json::{Value, json};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    async fn discover(fixture: &HookInstallFixture) -> Vec<Value> {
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
        while let Some(line) = lines.next_line().await.unwrap() {
            let message: Value = serde_json::from_str(&line).unwrap();
            if message["id"] == 1 {
                assert!(!initialized);
                assert!(
                    message["result"]["userAgent"]
                        .as_str()
                        .unwrap()
                        .starts_with("rch_discovery/0.179.0 ")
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
                drop(input);
                assert!(child.wait().await.unwrap().success());
                return rows[0]["hooks"].as_array().unwrap().clone();
            }
        }
        panic!("Codex discovery ended without a complete hooks/list reply");
    }

    let fixture = HookInstallFixture::new();
    fixture.frontend(true);
    let root = fixture.root.path().canonicalize().unwrap();
    let config = root.join("custom-user/config.toml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    let command = shell_words::quote(fixture.frontend.to_str().unwrap()).into_owned();
    let old = format!(
        "[hooks]\npre_tool_use = {}\n",
        toml::Value::String(command.clone())
    );
    std::fs::write(&config, &old).unwrap();
    let budget = std::time::Duration::from_secs(2);
    let before = tokio::time::timeout(budget, discover(&fixture))
        .await
        .unwrap();
    assert!(before.is_empty());
    assert_eq!(std::fs::read_to_string(&config).unwrap(), old);
    let install = fixture.output(&["agents", "install-hook", "codex"]);
    assert!(install.status.success());
    let installed = std::fs::read(&config).unwrap();
    let after = tokio::time::timeout(budget, discover(&fixture))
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
    assert_eq!(std::fs::read(&config).unwrap(), installed);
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
