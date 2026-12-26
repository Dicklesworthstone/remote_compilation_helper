//! Explicit, read-only host inspection. No model turn, command invocation or
//! trust update is part of discovery. Never put host text in diagnostics.

use super::AgentKind;
use super::hook::{CodexRegistration, codex_snapshot};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::time::{Instant, timeout_at};

// Each exact version has a live hooks/list contract test in integration/hook_tests.rs.
const CLIENT_VERSIONS: &[&str] = &["0.179.0", "0.180.0"];
const BUDGET: Duration = Duration::from_secs(2);
const MAX_REPLY: u64 = 256 * 1024;
const REVIEW: &str = "Review the Bash command and its source in Codex /hooks at this project.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Discovery {
    Unknown,
    Absent,
    Discovered,
    Multiple,
}

#[derive(Debug, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
enum Execution {
    Unknown,
}

#[derive(Debug, Serialize, JsonSchema)]
struct Observation {
    source: &'static str,
    scope: &'static str,
    enabled: bool,
    authorization: &'static str,
}

/// One observation per matching registration. A missing count means we
/// could not obtain a reliable answer, as distinct from an observed zero.
#[derive(Debug, Serialize, JsonSchema)]
pub struct HookDiscovery {
    discovery: Discovery,
    matched_count: Option<usize>,
    matches: Vec<Observation>,
    execution: Execution,
    pub client_version: Option<&'static str>,
    reason: &'static str,
    next_step: &'static str,
}

impl HookDiscovery {
    fn unknown(reason: &'static str, next_step: &'static str) -> Self {
        Self {
            discovery: Discovery::Unknown,
            matched_count: None,
            matches: Vec::new(),
            execution: Execution::Unknown,
            client_version: None,
            reason,
            next_step,
        }
    }

    fn observed(matches: Vec<Observation>, client_version: &'static str) -> Self {
        let (discovery, reason) = match matches.len() {
            0 => (
                Discovery::Absent,
                "No matching user hook found at this project",
            ),
            1 => (Discovery::Discovered, "One matching user hook found"),
            _ => (Discovery::Multiple, "Multiple matching user hooks found"),
        };
        Self {
            discovery,
            matched_count: Some(matches.len()),
            matches,
            execution: Execution::Unknown,
            client_version: Some(client_version),
            reason,
            next_step: REVIEW,
        }
    }
}

impl std::fmt::Display for HookDiscovery {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.discovery == Discovery::Unknown {
            write!(out, "Discovery unknown. ")?;
        }
        writeln!(out, "{}. Execution unknown.", self.reason)?;
        for observed in &self.matches {
            let enabled = if observed.enabled {
                "enabled"
            } else {
                "disabled"
            };
            writeln!(
                out,
                "    {} · {} · {} · {}",
                observed.source, observed.scope, enabled, observed.authorization
            )?;
        }
        write!(out, "  {}", self.next_step)
    }
}

/// Default status, ordinary listing and unsupported hosts never start a client.
pub async fn inspect_hook(kind: AgentKind, verify: bool) -> HookDiscovery {
    if kind != AgentKind::CodexCli {
        return HookDiscovery::unknown(
            "No supported discovery interface for this agent",
            "Check the agent's hook settings and review its tool invocation log.",
        );
    }
    if !verify {
        return HookDiscovery::unknown(
            "Host check not requested",
            "Run rch agents status codex --verify from the intended project.",
        );
    }
    let deadline = Instant::now() + BUDGET;
    let Some(config) = kind.default_config_path() else {
        return HookDiscovery::unknown("Cannot locate Codex user settings", REVIEW);
    };
    let Some(home) = config.parent().filter(|dir| dir.is_dir()) else {
        return HookDiscovery::unknown("Codex user directory unavailable", REVIEW);
    };
    let (Ok(cwd), Ok(executable)) = (std::env::current_dir(), which::which("codex")) else {
        return HookDiscovery::unknown("Codex or project directory unavailable", REVIEW);
    };
    match run_probe(&executable, home, &cwd, deadline).await {
        Ok(report) => report,
        Err(reason) => HookDiscovery::unknown(reason, REVIEW),
    }
}

type ProbeResult<T> = Result<T, &'static str>;
const INVALID: &str = "Incomplete or inconsistent Codex discovery response";
const TIMEOUT: &str = "Codex discovery timed out";
const SETTINGS: &str = "Cannot establish Codex user hook ownership";

async fn run_probe(
    executable: &Path,
    home: &Path,
    cwd: &Path,
    deadline: Instant,
) -> ProbeResult<HookDiscovery> {
    // JSON paths must be representable exactly. Avoid a lossy match or a
    // serialization panic for a non-UTF-8 Unix working directory.
    if home.to_str().is_none() || cwd.to_str().is_none() {
        return Err("Codex discovery requires UTF-8 paths");
    }
    // Reserve cleanup time even if a partial JSON line never terminates.
    let query_deadline = deadline - Duration::from_millis(150);
    let load = || {
        let root = home.to_owned();
        tokio::task::spawn_blocking(move || codex_snapshot(&root))
    };
    let expected = timeout_at(query_deadline, load())
        .await
        .map_err(|_| TIMEOUT)?
        .map_err(|_| SETTINGS)?
        .map_err(|_| SETTINGS)?;
    if Instant::now() >= query_deadline {
        return Err(TIMEOUT);
    }
    let mut child = Command::new(executable)
        .args(["app-server", "--listen", "stdio://"])
        .current_dir(cwd)
        .env("CODEX_HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| "Could not start Codex discovery")?;
    let query = async {
        let report = exchange(&mut child, home, cwd, &expected.registrations).await?;
        if !child.wait().await.map_err(|_| INVALID)?.success() {
            return Err(INVALID);
        }
        Ok(report)
    };
    let report = match timeout_at(query_deadline, query)
        .await
        .unwrap_or(Err(TIMEOUT))
    {
        Ok(report) => report,
        Err(reason) => {
            // A client may close stdout after a complete answer but never exit.
            let _ = child.start_kill();
            let _ = timeout_at(deadline, child.wait()).await;
            return Err(reason);
        }
    };
    let current = timeout_at(deadline, load())
        .await
        .map_err(|_| TIMEOUT)?
        .map_err(|_| SETTINGS)?
        .map_err(|_| SETTINGS)?;
    if current != expected {
        return Err("Codex settings changed during discovery");
    }
    Ok(report)
}

#[derive(Deserialize)]
struct Reply {
    id: Option<u64>,
    method: Option<String>,
    result: Option<Payload>,
    error: Option<Value>,
}

// Decode straight from the wire. An intermediate Value would silently accept
// contradictory duplicate keys such as two different enabled flags.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Payload {
    user_agent: Option<String>,
    codex_home: Option<PathBuf>,
    data: Option<Vec<Row>>,
}

async fn exchange(
    child: &mut Child,
    home: &Path,
    cwd: &Path,
    expected: &[CodexRegistration],
) -> ProbeResult<HookDiscovery> {
    let output = child.stdout.take().ok_or(INVALID)?;
    let mut reader = BufReader::new(output.take(MAX_REPLY + 1));
    let init = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "clientInfo": {"name": "rch_discovery", "title": "RCH discovery", "version": env!("CARGO_PKG_VERSION")},
            "capabilities": {"experimentalApi": true}
        }
    });
    child
        .stdin
        .as_mut()
        .ok_or(INVALID)?
        .write_all(format!("{init}\n").as_bytes())
        .await
        .map_err(|_| INVALID)?;
    let mut client_version = None;
    let mut report = None;
    let mut buf = Vec::new();
    let mut received = 0;
    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .await
            .map_err(|_| INVALID)?;
        if n == 0 {
            return report.ok_or(INVALID);
        }
        received += n as u64;
        if received > MAX_REPLY || !buf.ends_with(b"\n") {
            return Err(INVALID);
        }
        let reply: Reply = serde_json::from_slice(&buf).map_err(|_| INVALID)?;
        if reply.error.is_some() {
            return Err(INVALID);
        }
        match (reply.id, reply.method, reply.result) {
            // Host notifications can include private paths. Never relay them.
            (None, Some(_), None) => continue,
            (Some(1), None, Some(result)) if client_version.is_none() && result.data.is_none() => {
                let agent = result.user_agent.as_deref().ok_or(INVALID)?;
                let version = agent
                    .strip_prefix("rch_discovery/")
                    .and_then(|s| s.split_once(' '))
                    .filter(|(token, _)| token.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
                    .and_then(|(token, _)| super::detect::extract_version(token))
                    .and_then(|version| CLIENT_VERSIONS.iter().copied().find(|&v| v == version))
                    .ok_or("Unsupported Codex client version")?;
                if result.codex_home.as_deref() != Some(home) {
                    return Err(INVALID);
                }
                client_version = Some(version);
                let ready = json!({"jsonrpc":"2.0","method":"initialized","params":{}});
                let list =
                    json!({"jsonrpc":"2.0","id":2,"method":"hooks/list","params":{"cwds":[cwd]}});
                child
                    .stdin
                    .as_mut()
                    .ok_or(INVALID)?
                    .write_all(format!("{ready}\n{list}\n").as_bytes())
                    .await
                    .map_err(|_| INVALID)?;
            }
            (Some(2), None, Some(result)) if report.is_none() => {
                let version = client_version.ok_or(INVALID)?;
                let matches = evaluate(result, home, cwd, expected)?;
                report = Some(HookDiscovery::observed(matches, version));
                // Closing the actual pipe lets app-server exit. Keep draining
                // stdout so a second reply cannot contradict the first.
                drop(child.stdin.take());
            }
            _ => return Err(INVALID),
        }
    }
}

#[derive(Deserialize)]
struct Row {
    cwd: PathBuf,
    hooks: Vec<HostHook>,
    errors: Vec<Value>,
    warnings: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HostHook {
    key: String,
    event_name: String,
    handler_type: String,
    command: Option<String>,
    matcher: Option<String>,
    source: String,
    source_path: PathBuf,
    is_managed: bool,
    enabled: bool,
    trust_status: String,
    r#async: bool,
}

fn evaluate(
    result: Payload,
    home: &Path,
    cwd: &Path,
    expected: &[CodexRegistration],
) -> ProbeResult<Vec<Observation>> {
    let [row] = result.data.as_deref().ok_or(INVALID)? else {
        return Err(INVALID);
    };
    if result.user_agent.is_some()
        || result.codex_home.is_some()
        || row.cwd != cwd
        || !row.errors.is_empty()
    {
        return Err(INVALID);
    }
    let registrations: HashMap<_, _> = expected
        .iter()
        .filter_map(|reg| {
            let (file, i, j) = reg.source()?;
            Some((format!("{file}:pre_tool_use:{i}:{j}"), reg))
        })
        .collect();
    let mut keys = HashSet::new();
    let mut matches = Vec::new();
    for hook in &row.hooks {
        if !keys.insert(&hook.key) {
            return Err(INVALID);
        }
        if hook.event_name != "preToolUse" || hook.handler_type != "command" {
            continue;
        }
        let command = hook.command.as_deref().ok_or(INVALID)?;
        if !rch_common::hooks::is_rch_hook_command(command) {
            continue;
        }
        if hook.is_managed || hook.source != "user" || hook.r#async {
            return Err("Unexpected RCH registration source or execution mode");
        }
        let key = Path::new(&hook.key)
            .strip_prefix(home)
            .map_err(|_| INVALID)?;
        let reg = registrations
            .get(key.to_str().ok_or(INVALID)?)
            .ok_or(INVALID)?;
        let (file, i, j) = reg.source().ok_or(INVALID)?;
        let path = home.join(file);
        if hook.source_path != path
            || hook.key != format!("{}:pre_tool_use:{i}:{j}", path.display())
            || reg.command != command
            || reg.matcher != hook.matcher
            || (reg.disabled && hook.enabled)
        {
            return Err("Codex discovery differs from user settings");
        }
        let authorization = match hook.trust_status.as_str() {
            "untrusted" => "untrusted",
            "trusted" => "trusted",
            "modified" => "modified",
            _ => return Err(INVALID),
        };
        matches.push(Observation {
            source: file,
            scope: "Bash",
            enabled: hook.enabled,
            authorization,
        });
    }
    if !matches.is_empty() && matches.len() != expected.len() {
        return Err("Codex discovered only some user registrations");
    }
    if !row.warnings.is_empty() {
        let both_sources = format!(
            "loading hooks from both {} and {}; prefer a single representation for this layer",
            home.join("hooks.json").display(),
            home.join("config.toml").display()
        );
        if row.warnings.as_slice() != [both_sources] {
            return Err("Codex reported a discovery warning");
        }
    }
    Ok(matches)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn handler(home: &Path, index: usize) -> Value {
        let source = home.join("config.toml");
        json!({
            "key":format!("{}:pre_tool_use:{index}:0",source.display()),
            "sourcePath":source, "source":"user", "eventName":"preToolUse",
            "handlerType":"command", "command":"rch-hook", "matcher":"^Bash$",
            "async":false, "enabled":true, "isManaged":false, "trustStatus":"untrusted"
        })
    }

    fn registrations(home: &Path, count: usize) -> Vec<CodexRegistration> {
        let inline = "[[hooks.PreToolUse]]\nmatcher = '^Bash$'\n\
                      [[hooks.PreToolUse.hooks]]\ntype = 'command'\ncommand = 'rch-hook'\n";
        fs::write(home.join("config.toml"), inline.repeat(count)).unwrap();
        codex_snapshot(home).unwrap().registrations
    }

    fn listing(cwd: &Path, hooks: Vec<Value>) -> Value {
        json!({"data":[{"cwd":cwd,"hooks":hooks,"errors":[],"warnings":[]}]})
    }

    fn check_listing(
        result: Value,
        home: &Path,
        cwd: &Path,
        expected: &[CodexRegistration],
    ) -> ProbeResult<HookDiscovery> {
        let matches = evaluate(
            serde_json::from_value(result).map_err(|_| INVALID)?,
            home,
            cwd,
            expected,
        )?;
        Ok(HookDiscovery::observed(matches, "0.179.0"))
    }

    #[test]
    fn user_registration_requires_matching_source_command_scope_and_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let cwd = home.join("project");
        let expected = registrations(home, 1);
        let check = |hook| check_listing(listing(&cwd, vec![hook]), home, &cwd, &expected);
        let valid = handler(home, 0);
        let report = check(valid.clone()).unwrap();
        assert_eq!(report.discovery, Discovery::Discovered);
        assert_eq!(report.matched_count, Some(1));
        assert_eq!(report.matches[0].authorization, "untrusted");
        assert!(report.matches[0].enabled);
        assert_eq!(json!(report)["execution"], "unknown");
        assert!(!report.to_string().contains(home.to_str().unwrap()));
        for (key, value) in [
            ("matcher", json!("Bash")),
            ("command", json!("rch-hook --token PRIVATE")),
            ("sourcePath", json!(home.join("hooks.json"))),
            ("key", json!("wrong:pre_tool_use:0:0")),
            ("source", json!("project")),
            ("isManaged", json!(true)),
            ("async", json!(true)),
            ("trustStatus", json!("newStatus")),
            ("enabled", Value::Null),
        ] {
            let mut changed = valid.clone();
            changed[key] = value;
            let error = check(changed).unwrap_err();
            assert!(!error.contains("PRIVATE"));
        }
        let mut other = valid.clone();
        other["command"] = json!("rch-hook-helper");
        assert_eq!(check(other).unwrap().matched_count, Some(0));
        let wrong_cwd = listing(home, vec![valid.clone()]);
        assert!(check_listing(wrong_cwd, home, &cwd, &expected).is_err());
        let mut errors = listing(&cwd, vec![valid]);
        errors["data"][0]["errors"] = json!(["PRIVATE"]);
        assert!(check_listing(errors, home, &cwd, &expected).is_err());
    }

    #[test]
    fn duplicate_registrations_preserve_distinct_trust_and_enabled_states() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let expected = registrations(home, 2);
        let first = handler(home, 0);
        let mut second = handler(home, 1);
        second["trustStatus"] = json!("trusted");
        second["enabled"] = json!(false);
        let check = |hooks| check_listing(listing(home, hooks), home, home, &expected);
        let report = check(vec![first.clone(), second]).unwrap();
        assert_eq!(report.discovery, Discovery::Multiple);
        assert_eq!(report.matched_count, Some(2));
        assert_eq!(report.matches[0].authorization, "untrusted");
        assert_eq!(report.matches[1].authorization, "trusted");
        assert!(!report.matches[1].enabled);
        assert_eq!(json!(report)["execution"], "unknown");
        assert!(check(vec![first.clone()]).is_err());
        assert!(check(vec![first.clone(), first]).is_err());
        assert_eq!(check(vec![]).unwrap().discovery, Discovery::Absent);
    }

    #[test]
    fn both_sources_require_exact_positions_and_respect_per_hook_disablement() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let config = home.join("config.toml");
        let json = home.join("hooks.json");
        registrations(home, 1);
        fs::write(
            &json,
            json!({"hooks":{"PreToolUse":[{"matcher":"^Bash$","hooks":[
                {"type":"command","command":"other"},
                {"type":"command","command":"rch-hook"}
            ]}]}})
            .to_string(),
        )
        .unwrap();
        let key = format!("{}:pre_tool_use:0:1", json.display());
        let content = fs::read_to_string(&config).unwrap();
        fs::write(
            &config,
            format!("{content}[hooks.state.'{key}']\nenabled = false\n"),
        )
        .unwrap();
        let expected = codex_snapshot(home).unwrap().registrations;
        let mut external = handler(home, 0);
        external["key"] = json!(key);
        external["sourcePath"] = json!(json);
        let check = |value| check_listing(value, home, home, &expected);
        let mut response = listing(home, vec![external, handler(home, 0)]);
        response["data"][0]["warnings"] = json!([format!(
            "loading hooks from both {} and {}; prefer a single representation for this layer",
            json.display(),
            config.display()
        )]);
        assert!(check(response.clone()).is_err());
        response["data"][0]["hooks"][0]["enabled"] = json!(false);
        let report = check(response.clone()).unwrap();
        assert_eq!(report.discovery, Discovery::Multiple);
        assert_eq!(report.matches[0].source, "hooks.json");
        assert!(!report.matches[0].enabled);
        assert!(report.matches[1].enabled);
        response["data"][0]["warnings"] = json!(["PRIVATE"]);
        assert!(check(response).is_err());
    }

    #[tokio::test]
    async fn unsupported_and_opted_out_are_not_zero_observations() {
        for (agent, verify) in [(AgentKind::GeminiCli, true), (AgentKind::CodexCli, false)] {
            let result = inspect_hook(agent, verify).await;
            assert_eq!(result.discovery, Discovery::Unknown);
            assert!(result.matched_count.is_none());
            assert!(result.client_version.is_none());
            assert!(!result.next_step.is_empty());
        }
    }

    #[cfg(unix)]
    fn fixture_program(dir: &Path, script: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let file = dir.join("codex");
        fs::write(&file, format!("#!/bin/sh\nset -eu\n{script}\n")).unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o700)).unwrap();
        file
    }

    #[cfg(unix)]
    fn dialog(home: &Path, agent: &str) -> String {
        let init = json!({"id":1,"result":{"codexHome":home,"userAgent":agent}});
        let list = json!({"id":2,"result":listing(home, vec![])});
        format!(
            "read -r request\nprintf '%s\\n' {}\nread -r ready\nread -r list\nprintf '%s\\n' {}",
            shell_words::quote(&init.to_string()),
            shell_words::quote(&list.to_string())
        )
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn discovery_reports_only_the_exact_client_version_that_answered() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        for version in ["0.179.0", "0.180.0"] {
            let agent = format!("rch_discovery/{version} (test)");
            let executable = fixture_program(home, &dialog(home, &agent));
            let result = run_probe(&executable, home, home, Instant::now() + BUDGET)
                .await
                .unwrap();
            assert_eq!(result.client_version, Some(version));
            assert_eq!(result.matched_count, Some(0));
        }
        for agent in [
            "rch_discovery/0.181.0 (test)",
            "rch_discovery/0.180.1 (test)",
            "rch_discovery/0.180.0-extra (test)",
            "rch_discovery/0.179.0.1 (test)",
            "rch_discovery/0.180.0",
            "other/0.180.0 (test)",
        ] {
            let executable = fixture_program(home, &dialog(home, agent));
            let result = run_probe(&executable, home, home, Instant::now() + BUDGET).await;
            assert_eq!(
                result.unwrap_err(),
                "Unsupported Codex client version",
                "{agent}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unrepresentable_project_path_skips_the_client() {
        use std::os::unix::ffi::OsStrExt;
        let home = tempfile::tempdir().unwrap();
        let cwd = home
            .path()
            .join(std::ffi::OsStr::from_bytes(b"project-\xff"));
        fs::create_dir(&cwd).unwrap();
        let executable = fixture_program(home.path(), "printf 'started' > marker");
        let report = run_probe(&executable, home.path(), &cwd, Instant::now() + BUDGET).await;
        assert!(report.is_err());
        assert!(!cwd.join("marker").exists());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn require_clean_exit_stable_settings_and_bounded_stream() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        registrations(home, 1);
        let valid = dialog(home, "rch_discovery/0.179.0 (test)");
        let run = |program| run_probe(program, home, home, Instant::now() + BUDGET);
        let program = fixture_program(home, &valid);
        assert_eq!(run(&program).await.unwrap().discovery, Discovery::Absent);
        for script in [
            format!("{valid}\nexit 1"),
            format!("printf '%300000s\\n' '{{\"method\":\"notice\"}}'\n{valid}"),
            format!("{valid}\nprintf '\\n[features]\\nhooks = false\\n' >> config.toml"),
        ] {
            fixture_program(home, &script);
            assert!(run(&program).await.is_err());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn malformed_out_of_order_and_truncated_streams_never_report_success() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let init =
            json!({"id":1,"result":{"codexHome":home,"userAgent":"rch_discovery/0.179.0 (test)"}});
        let list = json!({"id":2,"result":listing(home, vec![])});
        let reply =
            |value: &Value| format!("printf '%s\\n' {}", shell_words::quote(&value.to_string()));
        let first = reply(&init);
        let last = reply(&list);
        let mut wrong_home = init.clone();
        wrong_home["result"]["codexHome"] = json!(home.join("other"));
        let mut unsupported = init.clone();
        unsupported["result"]["userAgent"] = json!("rch_discovery/0.181.0 (test)");
        let duplicate = list
            .to_string()
            .replacen("\"data\":", "\"data\":[],\"data\":", 1);
        let duplicate = shell_words::quote(&duplicate);
        for script in [
            format!("read -r request\n{last}\n{first}"),
            format!("read -r request\n{first}\n{first}"),
            format!("read -r request\n{first}\nread -r ready\nread -r list\n{last}\n{last}"),
            format!("read -r request\n{}", reply(&wrong_home)),
            format!("read -r request\n{}", reply(&unsupported)),
            format!(
                "read -r request\n{first}\nread -r ready\nread -r list\nprintf '%s\\n' {duplicate}"
            ),
            format!(
                "read -r request\nprintf '%s' {}",
                shell_words::quote(&init.to_string())
            ),
            "read -r request\nprintf '%s\\n' '{malformed'".to_owned(),
        ] {
            let executable = fixture_program(home, &script);
            let result = run_probe(&executable, home, home, Instant::now() + BUDGET).await;
            assert!(result.is_err());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_on_partial_line_or_stalled_exit_reaps_the_spawned_probe() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        for prefix in [
            "read -r request\nprintf '{'".to_owned(),
            format!(
                "{}\nexec 1>&-",
                dialog(home, "rch_discovery/0.180.0 (test)")
            ),
        ] {
            let script = format!("printf '%s' \"$$\" > probe.pid\n{prefix}\nexec sleep 20");
            let executable = fixture_program(home, &script);
            let deadline = Instant::now() + Duration::from_secs(1);
            let error = run_probe(&executable, home, home, deadline)
                .await
                .unwrap_err();
            assert_eq!(error, TIMEOUT);
            assert!(Instant::now() < deadline + Duration::from_millis(500));
            let pid = fs::read_to_string(home.join("probe.pid")).unwrap();
            let pid = rustix::process::Pid::from_raw(pid.parse().unwrap()).unwrap();
            assert_eq!(
                rustix::process::test_kill_process(pid),
                Err(rustix::io::Errno::SRCH)
            );
        }
    }
}
