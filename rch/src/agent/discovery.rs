//! Explicit, read-only host inspection. No model turn, command invocation or
//! trust update is part of discovery. Never put host text in diagnostics.

use super::AgentKind;
use super::hook::{CodexRegistration, codex_registrations};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::time::{Instant, timeout_at};

const CLIENT_VERSION: &str = "0.179.0";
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

    fn observed(matches: Vec<Observation>) -> Self {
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
            client_version: Some(CLIENT_VERSION),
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
    // Reserve cleanup time even if a partial JSON line never terminates.
    let query_deadline = deadline - Duration::from_millis(150);
    let load = || {
        let root = home.to_owned();
        tokio::task::spawn_blocking(move || codex_registrations(&root))
    };
    let expected = timeout_at(query_deadline, load())
        .await
        .map_err(|_| TIMEOUT)?
        .map_err(|_| SETTINGS)?
        .map_err(|_| SETTINGS)?;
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
    let result = timeout_at(query_deadline, exchange(&mut child, home, cwd, &expected))
        .await
        .unwrap_or(Err(TIMEOUT));
    if result.is_err() {
        let _ = child.start_kill();
    }
    let status = timeout_at(deadline, child.wait())
        .await
        .map_err(|_| TIMEOUT)?
        .map_err(|_| INVALID)?;
    let report = result?;
    if !status.success() {
        return Err(INVALID);
    }
    let current = timeout_at(deadline, load())
        .await
        .map_err(|_| TIMEOUT)?
        .map_err(|_| SETTINGS)?
        .map_err(|_| SETTINGS)?;
    if current != expected {
        return Err("Codex registrations changed during discovery");
    }
    Ok(report)
}

#[derive(Deserialize)]
struct Reply {
    id: Option<u64>,
    method: Option<String>,
    result: Option<Value>,
    error: Option<Value>,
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
    let mut initialized = false;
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
            (Some(1), None, Some(result)) if !initialized => {
                let agent = result["userAgent"].as_str().ok_or(INVALID)?;
                let version = agent
                    .strip_prefix("rch_discovery/")
                    .and_then(|s| s.split_once(' '))
                    .and_then(|(token, _)| super::detect::extract_version(token));
                if version.as_deref() != Some(CLIENT_VERSION) {
                    return Err("Unsupported Codex client version");
                }
                if result["codexHome"].as_str().map(Path::new) != Some(home) {
                    return Err(INVALID);
                }
                initialized = true;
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
            (Some(2), None, Some(result)) if initialized && report.is_none() => {
                report = Some(evaluate(result, home, cwd, expected)?);
                // Closing the actual pipe lets app-server exit. Keep draining
                // stdout so a second reply cannot contradict the first.
                drop(child.stdin.take());
            }
            _ => return Err(INVALID),
        }
    }
}

#[derive(Deserialize)]
struct Listing {
    data: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    cwd: PathBuf,
    hooks: Vec<HostHook>,
    errors: Vec<Value>,
    warnings: Vec<Value>,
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
    result: Value,
    home: &Path,
    cwd: &Path,
    expected: &[CodexRegistration],
) -> ProbeResult<HookDiscovery> {
    let listing: Listing = serde_json::from_value(result).map_err(|_| INVALID)?;
    let [row] = listing.data.as_slice() else {
        return Err(INVALID);
    };
    if row.cwd != cwd || !row.errors.is_empty() {
        return Err(INVALID);
    }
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
        let Some(file) = expected.iter().find_map(|r| {
            let (file, i, j) = r.source()?;
            let path = home.join(file);
            (r.command == command
                && r.matcher == hook.matcher
                && path == hook.source_path
                && hook.key == format!("{}:pre_tool_use:{i}:{j}", path.display()))
            .then_some(file)
        }) else {
            return Err("Codex discovery differs from user settings");
        };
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
    if matches.len() == 1 && expected.len() > 1 {
        return Err("Codex discovered only one of several user registrations");
    }
    if !row.warnings.is_empty() && matches.len() < 2 {
        return Err("Codex reported a discovery warning");
    }
    Ok(HookDiscovery::observed(matches))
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
        codex_registrations(home).unwrap()
    }

    fn listing(cwd: &Path, hooks: Vec<Value>) -> Value {
        json!({"data":[{"cwd":cwd,"hooks":hooks,"errors":[],"warnings":[]}]})
    }

    #[test]
    fn user_registration_requires_matching_source_command_scope_and_cwd() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let cwd = home.join("project");
        let expected = registrations(home, 1);
        let check = |hook| evaluate(listing(&cwd, vec![hook]), home, &cwd, &expected);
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
        assert!(evaluate(wrong_cwd, home, &cwd, &expected).is_err());
        let mut errors = listing(&cwd, vec![valid]);
        errors["data"][0]["errors"] = json!(["PRIVATE"]);
        assert!(evaluate(errors, home, &cwd, &expected).is_err());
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
        let check = |hooks| evaluate(listing(home, hooks), home, home, &expected);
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
    #[tokio::test]
    async fn malformed_out_of_order_and_truncated_streams_never_report_success() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let init = json!({"id":1,"result":{"codexHome":home,"userAgent":"rch_discovery/0.179.0 (test)"}});
        let list = json!({"id":2,"result":listing(home, vec![])});
        let reply = |value: &Value| format!("printf '%s\\n' {}", shell_words::quote(&value.to_string()));
        let first = reply(&init);
        let last = reply(&list);
        let mut wrong_home = init.clone();
        wrong_home["result"]["codexHome"] = json!(home.join("other"));
        let mut unsupported = init.clone();
        unsupported["result"]["userAgent"] = json!("rch_discovery/0.180.0 (test)");
        for script in [
            format!("read -r request\n{last}\n{first}"),
            format!("read -r request\n{first}\n{first}"),
            format!("read -r request\n{first}\nread -r ready\nread -r list\n{last}\n{last}"),
            format!("read -r request\n{}", reply(&wrong_home)),
            format!("read -r request\n{}", reply(&unsupported)),
            format!("read -r request\nprintf '%s' {}", shell_words::quote(&init.to_string())),
            "read -r request\nprintf '%s\\n' '{malformed'".to_owned(),
            "read -r request\nprintf '%300000s' x".to_owned(),
        ] {
            let executable = fixture_program(home, &script);
            let result = run_probe(&executable, home, home, Instant::now() + BUDGET).await;
            assert!(result.is_err());
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn timeout_on_partial_line_reaps_only_the_spawned_probe() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let executable = fixture_program(
            home,
            "printf '%s' \"$$\" > probe.pid\nread -r request\nprintf '{'\nexec sleep 20",
        );
        let deadline = Instant::now() + Duration::from_secs(1);
        let error = run_probe(&executable, home, home, deadline).await.unwrap_err();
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
