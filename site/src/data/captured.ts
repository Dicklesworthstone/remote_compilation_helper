/**
 * Output captured from rch 2.1.37 on 2026-12-04. Worker names are replaced, fields are trimmed to the ones shown, and
 * long lists are cut where marked with "…". Reason strings, codes and field names are as printed.
 * src/figures/trace.ts draws each one from this text and checks it against RCH's source when the site is built.
 * (`rch error explain` runs live in chapter 05, from the catalog engine.)
 */
export const capturedFrom = { version: "2.1.37", date: "2026-12-04" };
export const captured = [
  {
    id: "diagnose",
    command: 'rch --json diagnose "cargo test --workspace"',
    note: "Ask why before a build runs. This one was captured with the fleet full, so every worker says why it declined.",
    lang: "json",
    text: `{
  "api_version": "1.0",
  "command": "diagnose",
  "success": true,
  "data": {
    "classification": {
      "is_compilation": true, "confidence": 0.95, "kind": "cargo_test", "reason": "cargo test"
    },
    "decision": {
      "would_intercept": true,
      "reason": "Compilation command with confidence 0.95 >= threshold 0.85"
    },
    "worker_selection": {
      "estimated_cores": 4,
      "worker": null,
      "reason": "all_workers_busy",
      "inventory": [
        { "worker_id": "atlas", "outcome": "excluded",
          "reason": "build disk headroom requires 50 GiB including active reservations and the reserve floor; worker reported 25 GiB free",
          "reason_codes": ["disk_headroom_insufficient"] },
        { "worker_id": "bolt", "outcome": "excluded",
          "reason": "available slots 2 < 4", "reason_codes": ["slots.insufficient"] },
        { "worker_id": "cinder", "outcome": "excluded",
          "reason": "worker status is Unreachable", "reason_codes": ["worker.status_not_assignable"] },
        { "worker_id": "win1", "outcome": "excluded",
          "reason": "worker declares os=windows, so it takes only commands targeting that OS",
          "reason_codes": ["os.declared_mismatch"] },
        …
      ]
    },
    "placement": { "strict_remote_policy": "off", "queue_policy": "queue_when_busy", "target_dir_policy": "pooled" }
  }
}`,
  },
  {
    id: "capabilities",
    command: "rch capabilities --json",
    note: "One call tells an agent the commands, environment variables, output formats and what each exit code means for its next step. These codes are for rch’s own commands; a build run through `rch exec` exits with the build’s status.",
    lang: "json",
    text: `{
  "data": {
    "exit_codes": [
      { "code": 0, "meaning": "success",
        "agent_action": "Continue; stdout contains the requested data in machine mode." },
      { "code": 1, "meaning": "general error or degraded health",
        "agent_action": "Read stderr or the JSON error/remediation fields; do not retry blindly." },
      { "code": 100, "meaning": "network or SSH failure",
        "agent_action": "Run \`rch workers probe --all --json\` and inspect RCH-E1xx errors." },
      { "code": 101, "meaning": "worker error",
        "agent_action": "Inspect \`rch workers list --json\` and worker capability mismatches." },
      …
    ],
    "commands": […], "env_vars": […], "output_formats": […], "recommended_commands": […]
  }
}`,
  },
];
