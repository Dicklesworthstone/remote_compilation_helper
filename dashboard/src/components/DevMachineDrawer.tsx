import { memo, useMemo, useState } from "react";
import { fmtAge, fmtDuration, fmtGiB, fmtUptime } from "../derive";
import { commandSummary, compilerSurvey, isHookDead, isStalledBuild, jobInspection, jobRecoveryHint, mountLabel, orphanNotice, recentWorkerBuilds, recordLocation } from "../problems";
import type { ActiveBuild, BuildCancellation, BuildTiming, DispatcherView, QueuedBuild } from "../types";
import { useDialog } from "./useDialog";

interface Props {
  d: DispatcherView | null;
  /** When the snapshot was taken — build ages are judged against it, never the reader's clock. */
  snapshotMs: number;
  /** Shared reader clock (epoch ms) from App so compiler survey staleness matches Overview and Problems. */
  now: number;
  onClose: () => void;
  /** Cross-links: ids resolve against the fleet-wide views held in App. */
  onOpenWorker: (id: string) => void;
  fleetWorkerIds: ReadonlySet<string>;
}

function Row({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="kv">
      <dt>{k}</dt>
      <dd>{v ?? "—"}</dd>
    </div>
  );
}

const phaseLabels: Record<keyof BuildTiming, string> = {
  classify: "Classification",
  select: "Worker selection",
  pre_sync: "Before upload",
  sync_up: "Source upload",
  pre_exec: "Before execution",
  exec: "Execution",
  confirm: "Completion checks",
  sync_down: "Artifact download",
  cleanup: "Cleanup",
  total: "Pipeline total",
};

function PhaseTimings({ timing }: { timing: BuildTiming }) {
  return (
    <details className="build-timing">
      <summary>Phase timings</summary>
      <dl>
        {(Object.keys(phaseLabels) as (keyof BuildTiming)[]).map((phase) => {
          const ms = timing[phase];
          return ms == null ? null : (
            <div key={phase}>
              <dt>{phaseLabels[phase]}</dt>
              <dd title={`${ms} ms`}>{fmtDuration(ms)}</dd>
            </div>
          );
        })}
      </dl>
    </details>
  );
}

const cancelLabels: Record<BuildCancellation["reason_code"], string> = {
  user: "User request",
  timeout: "Timeout",
  stuck_detector: "Stuck detector",
  queue_eviction: "Queue eviction",
  phantom_build_forgotten: "Phantom build forgotten",
};

function CancellationDetail({ record }: { record: BuildCancellation }) {
  const { reason_code, origin, final_state, escalation_stage, cleanup_ok } = record;
  const forgotten = reason_code === "phantom_build_forgotten" || final_state === "forgotten";
  return (
    <span>
      <strong title={reason_code}>{cancelLabels[reason_code]}</strong>
      {origin && origin !== reason_code && ` · ${origin}`}
      {!forgotten && ` · cancellation ${final_state ?? "recorded"}`}
      {record.remote_kill_attempted && " · remote kill attempted"}
      {escalation_stage === "term" && " · SIGTERM stage"}
      {escalation_stage === "sigkill" && " · SIGKILL stage"}
      {cleanup_ok === false && <span className="fail-mark"> · cleanup failed</span>}
      {cleanup_ok === true && !forgotten && " · cleanup OK"}
      {forgotten && " · check worker for remaining processes"}
    </span>
  );
}

function JobJournal({ row, dev }: { row: ActiveBuild | QueuedBuild; dev: string }) {
  const command = jobInspection(row);
  if (!command) return null;
  const active = "hook_alive" in row;
  const notice = active && orphanNotice(row);
  const recovery = active && jobRecoveryHint(row);
  return (
    <div className="job-inspection">
      {notice && <div>{notice}</div>}
      Inspect {row.local_wrapper_id ? (active ? "owner" : "waiter") : "admission"} on {dev}
      <code>{command}</code>
      {recovery && <span>{recovery}</span>}
    </div>
  );
}

const failureLabels: Record<string, string> = {
  tests_failed: "Test failures",
  build_failed: "Build failures",
  worker_refused: "Worker refusals",
  timed_out: "Timeouts",
  killed: "Killed",
  failed: "Unclassified failures",
  unknown: "Unknown cause",
};

function rankedCounts(counts?: Record<string, number>) {
  return Object.entries(counts ?? {}).sort(([a, x], [b, y]) => y - x || a.localeCompare(b, "en"));
}

function TestCommands({ tests }: { tests: NonNullable<DispatcherView["tests"]> }) {
  const { runs, passed, failed, scope } = tests;
  const windowLabel = scope?.source === "stored_history"
    ? "all stored records"
    : scope?.source === "recent_memory" &&
        Number.isSafeInteger(scope.max_records) && scope.max_records >= runs
      ? `recent memory up to ${scope.max_records}`
      : "scope unknown";
  const failures = rankedCounts(tests.failures_by_reason);
  const codes = rankedCounts(tests.worker_refusals_by_code).map(([code, count]) => (
    <div key={code} className="kv">
      <dt>
        {code === "unknown" ? "Unknown code" : (
          <code style={{ overflowWrap: "anywhere" }}>
            {code.split("_").map((part, i) => (
              <span key={i}>{i > 0 && <>_<wbr /></>}{part}</span>
            ))}
          </code>
        )}
      </dt>
      <dd>{count}</dd>
    </div>
  ));
  return (
    <div className="kv-group">
      <h4>Test commands ({windowLabel})</h4>
      <dl style={{ margin: 0 }}>
        <Row
          k="Outcomes"
          v={<>{runs} total · {passed} succeeded · <span style={{ whiteSpace: "nowrap" }}>{failed} failed</span></>}
        />
        {failed > 0 && failures.length === 0 && <Row k="Failure reasons" v="Unavailable" />}
        {failures.map(([reason, count]) => (
          <Row key={reason} k={failureLabels[reason] ?? "Unknown cause"} v={count} />
        ))}
        {!!tests.failures_by_reason?.worker_refused && codes.length === 0 && (
          <Row k="Worker refusal codes" v="Unavailable" />
        )}
      </dl>
      {codes.length > 0 && (
        <>
          <h4 style={{ marginTop: 12 }}>Worker refusals by code</h4>
          <dl style={{ margin: 0 }}>{codes.slice(0, 3)}</dl>
          {codes.length > 3 && (
            <details>
              <summary style={{ cursor: "pointer", fontSize: 13 }}>
                {codes.length - 3} more {codes.length === 4 ? "code" : "codes"}
              </summary>
              <dl style={{ margin: 0 }}>{codes.slice(3)}</dl>
            </details>
          )}
        </>
      )}
    </div>
  );
}

export function DevMachineDrawer({ d, snapshotMs, now, onClose, onOpenWorker, fleetWorkerIds }: Props) {
  const { ref, onCancel, onClick, onKeyDown } = useDialog(d != null, onClose);
  const [copied, setCopied] = useState(false);

  // Deterministic, index-free list keys: an occurrence counter appended at
  // data-mapping time keeps identical hints/builds from colliding.
  const hintRows = useMemo(() => {
    const seen = new Map<string, number>();
    return (d?.remediation_hints ?? []).map((h) => {
      const base = `${h.worker_id ?? ""}|${h.reason_code ?? ""}|${h.message ?? ""}`;
      const n = (seen.get(base) ?? 0) + 1;
      seen.set(base, n);
      return { ...h, key: n === 1 ? base : `${base}|${n}` };
    });
  }, [d?.remediation_hints]);

  // This dispatcher's OWN derated view of the pool — the thing no other
  // surface shows. rchd derates each worker from live telemetry independently
  // on every box, and a worker derated to 0 slots is invisible to any build,
  // which is how a machine silently goes local-only.
  const pool = useMemo(() => {
    const ws = d?.workers ?? [];
    const total = ws.reduce((n, w) => n + (w.total_slots ?? 0), 0);
    const used = ws.reduce((n, w) => n + (w.used_slots ?? 0), 0);
    const zero = ws.filter((w) => w.total_slots === 0).length;
    return { count: ws.length, total, used, zero };
  }, [d?.workers]);

  const s = d?.build_stats;

  // Early return AFTER all hooks: a closed drawer must unmount its <dialog>.
  // A closed native dialog stays in the DOM (display:none), and tests plus the
  // padding-click guard assert on its removal — early return keeps them honest.
  if (!d) return null;
  const pinned = d.workers_pinned_only;
  const survey = compilerSurvey(d, now);
  const commands = commandSummary(d.commands);
  const last = survey.last_success;
  const poolTime = d.readiness?.observed_unix_ms;
  const observed = poolTime == null ? null : new Date(poolTime).toJSON();

  return (
    <dialog
      ref={ref}
      className="drawer"
      aria-label={d ? `${d.id} dev machine details` : "Dev machine details"}
      onCancel={onCancel}
      onClick={onClick}
      onKeyDown={onKeyDown}
    >
      <div className="drawer-head">
        <h3>{d.id}</h3>
        <span className={`pill dev-${d.level}`}>{d.level}</span>
        <span style={{ flex: 1 }} />
        <button className="icon-btn" onClick={onClose}>
          Close
        </button>
      </div>
      <div className="drawer-host">
        <span>dev machine · dispatches builds to the pool</span>
        <button
          className="link"
          onClick={() => {
            navigator.clipboard
              ?.writeText("rch status")
              .then(() => setCopied(true))
              .catch(() => setCopied(false));
            setTimeout(() => setCopied(false), 1500);
          }}
          title="Copy the rch status command"
        >
          {copied ? "copied ✓" : "copy status cmd"}
        </button>
      </div>

      <div className="kv-group">
        <h4>Offload posture</h4>
        <dl style={{ margin: 0 }}>
          <Row k="Assessment" v={d.levelReason} />
          <Row
            k="Build records"
            v={
              d.records.scope ? `${d.records.total} ${d.records.scope}` : "Unavailable"
            }
          />
          {d.records.first_ms != null && d.records.last_ms != null && (
            <Row k={`Dated completions (${d.records.dated}/${d.records.total})`}
              v={`${new Date(d.records.first_ms).toISOString()} – ${new Date(d.records.last_ms).toISOString()}`} />
          )}
          <Row k="rch posture" v={d.posture ?? "—"} />
          <Row k="Description" v={d.posture_description ?? "—"} />
          {d.readiness && (
            <Row
              k="Pool observation"
              v={
                <>
                  {d.readiness.slots == null
                    ? "Unknown capacity"
                    : `${d.readiness.slots} available slot${d.readiness.slots === 1 ? "" : "s"}`}
                  {d.readiness.reason && <> · {d.readiness.reason.replaceAll("_", " ")}</>}
                  {d.readiness.maintenance_generation != null && (
                    <> · generation {d.readiness.maintenance_generation}</>
                  )}
                  {observed && <> · {observed}</>}
                </>
              }
            />
          )}
          <Row k="Records by location" v={d.records.scope
            ? `${d.records.remote} remote · ${d.records.local} local · ${d.records.unknown} unknown`
            : "Unavailable"} />
          <Row k="Commands (24 h)" v={commands.share} />
          {commands.others && <Row k="Other commands" v={commands.others} />}
          {d.commands?.first_started_unix_ms != null && (
            <Row k="First counted command" v={new Date(d.commands.first_started_unix_ms).toISOString()} />
          )}
          {d.commands?.as_of_unix_ms != null && (
            <Row k="Commands counted at" v={new Date(d.commands.as_of_unix_ms).toISOString()} />
          )}
          <Row k="Avg build (retained)" v={fmtDuration(s?.avg_duration_ms ?? null)} />
          <Row k="Failures (retained)" v={s ? s.failure : "—"} />
        </dl>
      </div>

      <div className="kv-group">
        <h4>Daemon</h4>
        <dl style={{ margin: 0 }}>
          <Row k="Version" v={d.daemon?.version ?? "—"} />
          <Row k="Uptime" v={fmtUptime(d.daemon?.uptime_secs ?? null)} />
          <Row k="PID" v={d.daemon?.pid ?? "—"} />
          <Row
            k="Workers healthy"
            v={`${d.daemon?.workers_healthy ?? "—"} / ${d.daemon?.workers_total ?? "—"}`}
          />
          <Row
            k="Reported free slots"
            v={`${d.daemon?.slots_available ?? "—"} / ${d.daemon?.slots_total ?? "—"}`}
          />
          <Row k="Active / queued" v={`${d.active_builds} / ${d.queued_builds}`} />
        </dl>
      </div>

      <div className="kv-group">
        <h4>Interception on this box</h4>
        <p className="note">
          Three ways a dev machine quietly stops offloading while every worker looks fine: no hook,
          no shim, or compiles started outside both. <code>unknown</code> means the probe did not
          answer — not that it is fine.
        </p>
        <dl style={{ margin: 0 }}>
          <Row
            k="Claude Code hook"
            v={
              d.hook ? (
                d.hook.claude_code === true ? (
                  "installed"
                ) : d.hook.claude_code === false ? (
                  <span className="fail-mark">NOT INSTALLED — run rch hook install</span>
                ) : (
                  "unknown"
                )
              ) : (
                "unknown (probe did not answer)"
              )
            }
          />
          {d.hook && d.hook.agents.length > 0 && (
            <Row
              k="Other agents"
              v={d.hook.agents
                .filter(([a]) => a !== "ClaudeCode")
                .map(([a, ok]) => `${a}: ${ok ? "installed" : "missing"}`)
                .join(" · ")}
            />
          )}
          <Row
            k="cargo shim"
            v={
              d.shim ? (
                d.shim.installed === false ? (
                  <span className="fail-mark">not installed — run rch shim install</span>
                ) : d.shim.installed === true ? (
                  `installed${d.shim.up_to_date === false ? " · OUT OF DATE" : ""}${d.shim.on_path === false ? " · SHADOWED on PATH" : ""}` +
                  `${d.shim.interception ? ` · ${d.shim.interception}` : ""}` +
                  `${d.shim.toolchains_wrapped != null && d.shim.toolchains_total != null ? ` · ${d.shim.toolchains_wrapped}/${d.shim.toolchains_total} toolchains wrapped` : ""}`
                ) : (
                  "unknown"
                )
              ) : (
                "unknown (probe did not answer)"
              )
            }
          />
          <Row
            k="Unmanaged Cargo and rustc"
            v={
              survey.count == null ? (
                <>Unknown ({survey.reason?.replaceAll("_", " ")})
                  {survey.raw_count != null && <> · raw count {survey.raw_count}</>}
                  {last && <> · last scan found {last.count}, {fmtAge((now - last.observed_unix_ms) / 1000)}</>}
                </>
              ) : (
                <span className={survey.count > 0 ? "fail-mark" : undefined}>
                  {survey.count} · Linux dispatcher scan {fmtAge(survey.age_seconds)} ({survey.refresh})
                </span>
              )
            }
          />
          <Row
            k="rch doctor"
            v={
              d.doctor ? (
                d.doctor.failed > 0 ? (
                  <span className="fail-mark">
                    {d.doctor.failed} failed · {d.doctor.warnings} warnings · {d.doctor.passed}/
                    {d.doctor.total} passed
                  </span>
                ) : d.doctor.warnings > 0 ? (
                  `${d.doctor.warnings} warning${d.doctor.warnings === 1 ? "" : "s"} · ${d.doctor.passed}/${d.doctor.total} passed`
                ) : (
                  `${d.doctor.passed}/${d.doctor.total} passed`
                )
              ) : (
                "unknown (probe did not answer)"
              )
            }
          />
          {d.doctor && d.doctor.failing.length > 0 && (
            <Row
              k="Doctor findings"
              v={
                <span>
                  {d.doctor.failing.map((c, i) => (
                    <span key={`${c[0]}|${i}`} style={{ display: "block" }}>
                      <span className={c[1] === "fail" ? "fail-mark" : undefined}>{c[0]}</span>
                      {c[2] ? ` — ${c[2]}` : ""}
                      {c[3] ? " (fixable: rch doctor --fix)" : ""}
                    </span>
                  ))}
                </span>
              }
            />
          )}
          {d.collection_errors.length > 0 && (
            <Row
              k="Probe errors"
              v={<span className="fail-mark">{d.collection_errors.join(" · ")}</span>}
            />
          )}
          {d.convergence && d.convergence.status && d.convergence.status !== "unknown" && (
            <Row
              k="Repo convergence"
              v={`${d.convergence.status} · ${d.convergence.ready} ready · ${d.convergence.drifting} drifting · ${d.convergence.failed} failed`}
            />
          )}
        </dl>
      </div>

      {d.tests && d.tests.runs > 0 && <TestCommands tests={d.tests} />}

      {(d.active_builds > 0 || d.active_records.length > 0 || d.queued_builds > 0 || d.queued_records.length > 0) && (
        <div className="kv-group">
          <h4>
            Builds in flight ({d.active_builds} active · {d.queued_builds} queued)
          </h4>
          {d.active_builds > d.active_records.length && (
            <p>Showing {d.active_records.length} of {d.active_builds} active builds.</p>
          )}
          {d.queued_builds > d.queued_records.length && (
            <p className="note">
              Showing {d.queued_records.length} of {d.queued_builds} queued builds. Run <code>rch queue --json</code> on {d.id} for the live queue.
            </p>
          )}
          <div className="builds inflight">
            {d.active_records.map((b, i) => {
              // Same rules as the problem list and the card — see src/problems.js.
              const dead = isHookDead(b);
              const stalled = isStalledBuild(b);
              return (
                <div
                  key={`${b.id ?? ""}|${i}`}
                  className="build-row"
                  title={b.command ?? undefined}
                >
                  <span className={`pill ${dead ? "critical" : stalled ? "warn" : "busy"}`}>
                    {b.orphan_status === "orphaned" ? "orphaned" : dead ? "hook dead" : stalled ? "stalled" : (b.phase ?? "active")}
                  </span>
                  <span className="build-proj">{b.project ?? "—"}</span>
                  {b.worker_id && fleetWorkerIds.has(b.worker_id) ? (
                    <button
                      className="link"
                      onClick={() => onOpenWorker(b.worker_id as string)}
                      title={`Open worker ${b.worker_id}`}
                    >
                      {b.worker_id}
                    </button>
                  ) : (
                    <span className="metric-value">{b.worker_id ?? "—"}</span>
                  )}
                  <span
                    className="metric-value build-age"
                    title="build age / since last progress (snapshot time)"
                  >
                    {b.build_age_secs != null ? fmtAge(b.build_age_secs).replace(" ago", "") : "—"}
                    {b.progress_age_secs != null && b.progress_age_secs > 120 && (
                      <span className="stall-mark">
                        {" "}
                        · no progress {fmtAge(b.progress_age_secs).replace(" ago", "")}
                      </span>
                    )}
                  </span>
                  <span className="metric-value">
                    {b.slots != null ? `${b.slots} slots` : ""}
                    {b.id ? ` · #${b.id}` : ""}
                  </span>
                  <JobJournal row={b} dev={d.id} />
                </div>
              );
            })}
            {d.queued_records.map((q, i) => (
              <div
                key={`q|${q.id ?? ""}|${i}`}
                className="build-row"
                title={q.command ?? undefined}
              >
                <span className="pill warn">queued #{q.position ?? "?"}</span>
                <span className="build-proj">{q.project ?? "—"}</span>
                <span className="metric-value">needs {q.slots_needed ?? "?"} slots</span>
                <span className="metric-value build-age">waiting {q.wait_time ?? "—"}</span>
                <span className="metric-value">{q.id ? `#${q.id}` : ""}</span>
                {q.blocked_by.length > 0 && (
                  <div className="queue-blockers">
                    Blocked by
                    {q.blocked_by.map(({ cause, workers }, group) => (
                      <div key={group}>
                        <code>{cause}</code>{" · "}
                        {workers.map((worker, index) => (
                          <span key={index}>
                            {index > 0 && ", "}
                            {fleetWorkerIds.has(worker)
                              ? <button className="link" onClick={() => onOpenWorker(worker)}>{worker}</button>
                              : worker}
                          </span>
                        ))}
                      </div>
                    ))}
                  </div>
                )}
                <JobJournal row={q} dev={d.id} />
              </div>
            ))}
          </div>
        </div>
      )}

      {(d.alert_records.length > 0 || d.issue_records.length > 0) && (
        <div className="kv-group">
          <h4>Daemon alerts & issues ({d.alert_records.length + d.issue_records.length})</h4>
          {d.alert_records.map((a, i) => {
            const sinceMs = a.first_seen ? Date.parse(a.first_seen) : NaN;
            return (
              <div key={`a|${a.kind ?? ""}|${a.worker_id ?? ""}|${i}`} className="hint">
                <div className="hint-top">
                  <span
                    className={`pill ${a.severity === "critical" || a.severity === "error" ? "critical" : "warn"}`}
                  >
                    {a.kind ?? a.severity ?? "alert"}
                  </span>
                  {a.worker_id && fleetWorkerIds.has(a.worker_id) ? (
                    <button className="link" onClick={() => onOpenWorker(a.worker_id as string)}>
                      {a.worker_id}
                    </button>
                  ) : (
                    a.worker_id && <span className="metric-value">{a.worker_id}</span>
                  )}
                  <span className="metric-value">
                    {a.state ?? ""}
                    {Number.isFinite(sinceMs)
                      ? ` · since ${fmtAge((snapshotMs - sinceMs) / 1000)}`
                      : ""}
                  </span>
                </div>
                <div className="hint-msg">{a.message}</div>
              </div>
            );
          })}
          {d.issue_records.map((it, i) => (
            <div key={`i|${it.summary ?? ""}|${i}`} className="hint">
              <div className="hint-top">
                <span
                  className={`pill ${it.severity === "critical" || it.severity === "error" ? "critical" : "warn"}`}
                >
                  {it.severity ?? "issue"}
                </span>
              </div>
              <div className="hint-msg">{it.summary}</div>
              {it.remediation && <div className="hint-action">→ {it.remediation}</div>}
            </div>
          ))}
        </div>
      )}

      <div className="kv-group">
        <h4>This machine's view of the pool</h4>
        <p className="note">
          Slot counts include reserved capacity. Each dispatcher can restrict placement independently.
        </p>
        <dl style={{ margin: 0 }}>
          <Row k="Workers seen" v={pool.count} />
          <Row k="Derated slots" v={`${pool.used} used / ${pool.total} total`} />
          <Row k="Zero-slot workers" v={pool.zero > 0 ? `${pool.zero} of ${pool.count}` : "none"} />
          <Row k="Pinned only" v={pinned ?? "Unknown"} />
          {d.worker_conflicts.map((w) => {
            const p = w.pressure;
            const trigger = mountLabel(p?.mounts_v1?.trigger);
            const disk = p?.disk_source && mountLabel(p.mounts_v1?.[p.disk_source]);
            return (
              <Row key={`conflict-${w.id}`} k="Worker ID conflict" v={
                <span style={{ overflowWrap: "anywhere" }}>
                  <strong>{w.id}</strong> · {w.user || "?"}@{w.host || "?"}
                  <br />{w.status ?? "unknown"} · {w.used_slots ?? "?"}/{w.total_slots ?? "?"} slots
                  <br />Pressure {p?.state ?? "unknown"}{trigger && ` on ${trigger}`}
                  {p?.disk_free_gb != null && (
                    <><br />{disk ?? "Disk"} · {fmtGiB(p.disk_free_gb, 1)} free</>
                  )}
                </span>
              } />
            );
          })}
          {d.worker_holds?.map(({ worker, hold }) => (
            <Row key={worker} k={hold === "pinned_only" ? "Requires pin" : hold} v={
              fleetWorkerIds.has(worker)
                ? <button className="link" onClick={() => onOpenWorker(worker)}>{worker}</button>
                : worker
            } />
          ))}
          {d.growth_caps.map(({ worker, max_build_growth_gib, source }) => (
            <Row key={`cap-${worker}`} k="Build growth cap" v={
              <>
                {fleetWorkerIds.has(worker)
                  ? <button className="link" onClick={() => onOpenWorker(worker)}>{worker}</button>
                  : worker}
                {` · ${max_build_growth_gib} GiB (${source})`}
              </>
            } />
          ))}
        </dl>
        {d.worker_conflicts.length > 0 && (
          <p className="note">
            These IDs have different SSH hosts or users across dispatchers. Their slots count
            here only. Compare <code>rch workers list --json</code> on each affected machine.
          </p>
        )}
        {d.growth_caps.length > 0 && (
          <p className="note">
            Each cap limits disk growth per build.{" "}
            {d.growth_caps.some((cap) => cap.source === "workers.toml") &&
              "The daemon may still be using an older file. "}
            Preview the allowance and protected floor with <code>rch admit --worker &lt;id&gt; -- &lt;command&gt;</code>.
          </p>
        )}
        {pinned != null && pinned > 0 && (
          <p className="note">
            Use <code style={{ whiteSpace: "nowrap" }}>--worker &lt;id&gt;</code> to select one reserved worker.
            Health, disk and slot checks still apply. A full drain also blocks pinned jobs.
          </p>
        )}
        {pool.zero > 0 && (
          <p className="warn-note">
            {pool.zero} worker{pool.zero === 1 ? "" : "s"} derated to 0 slots — invisible to any
            build from this box.
          </p>
        )}
      </div>

      {hintRows.length > 0 && (
        <div className="kv-group">
          <h4>Remediation hints ({hintRows.length})</h4>
          {hintRows.map((h) => (
            <div key={h.key} className="hint">
              <div className="hint-top">
                <span className={`pill ${h.severity === "critical" ? "critical" : "warn"}`}>
                  {h.severity ?? "info"}
                </span>
                {h.worker_id && <span className="metric-value">{h.worker_id}</span>}
              </div>
              <div className="hint-msg">{h.message}</div>
              {h.suggested_action && <div className="hint-action">→ {h.suggested_action}</div>}
            </div>
          ))}
        </div>
      )}

      <RecentBuilds dev={d} fleetWorkerIds={fleetWorkerIds} snapshotMs={snapshotMs} onOpen={onOpenWorker} />
    </dialog>
  );
}

type RecentBuildProps = {
  snapshotMs: number;
  onOpen: (id: string) => void;
} & (
  | { dev: DispatcherView; fleetWorkerIds: ReadonlySet<string> }
  | { workerId: string; devs: DispatcherView[] }
);

export const RecentBuilds = memo(function RecentBuilds(props: RecentBuildProps) {
  const byWorker = "workerId" in props;
  const devs = byWorker ? props.devs : [props.dev];
  const rows = devs.flatMap((d) => {
    const builds = byWorker ? recentWorkerBuilds(d.recent_builds, props.workerId) : d.recent_builds;
    const seen = new Map<string, number>();
    return builds.map((b) => {
      // Build IDs are local to the dispatcher. Older rows may have no ID.
      const base = JSON.stringify([d.id, b.id ?? [b.completed_at, b.project, b.worker_id, b.duration_ms, b.exit_code]]);
      const n = (seen.get(base) ?? 0) + 1;
      seen.set(base, n);
      const completedMs = b.completed_at ? Date.parse(b.completed_at) : NaN;
      const location = recordLocation(b.location);
      const peer = byWorker ? d.id : b.worker_id;
      return {
        ...b,
        key: `${base}|${n}`,
        from: d.id,
        peer,
        openPeer: peer != null && location === "remote" && (byWorker || props.fleetWorkerIds.has(peer))
          ? () => props.onOpen(peer) : null,
        location,
        ago: fmtAge((props.snapshotMs - completedMs) / 1000),
      };
    });
  });
  return (
    <div className="kv-group">
      <h4>Recent builds ({rows.length})</h4>
      {byWorker && rows.length > 0 && (
        <p className="note">Up to five remote builds per dev machine, newest first on each.</p>
      )}
      {rows.length === 0 ? (
        <div className="empty" style={{ padding: 16 }}>
          {byWorker ? "No matching builds in recent history" : "no builds recorded"}
        </div>
      ) : (
        <div className="builds recent">
          {rows.map((b) => (
            <div key={b.key} className="build-row">
              <span className={`pill ${b.location === "remote" ? "healthy" : b.location === "local" ? "warn" : "idle"}`}>
                {b.location}
              </span>
              <span className="build-proj" title={b.command ?? undefined}>
                {b.project ?? "—"}
              </span>
              {b.openPeer ? (
                <button
                  className="link build-worker"
                  onClick={b.openPeer}
                  title={`Open ${byWorker ? "dev machine" : "worker"} ${b.peer}`}
                >
                  {b.peer}
                </button>
              ) : (
                <span className="metric-value build-worker">{b.peer ?? (b.location === "remote" ? "?" : "—")}</span>
              )}
              <span className="metric-value build-age" title="when the build finished (snapshot time)">
                {b.ago}
              </span>
              <span className="metric-value" title={b.duration_ms == null ? undefined : `${b.duration_ms} ms`}>
                {fmtDuration(b.duration_ms)}
                {b.exit_code != null && b.exit_code !== 0 && <span className="fail-mark"> · exit {b.exit_code}</span>}
              </span>
              {(b.id || b.cancellation) && (
                <div className="build-completion">
                  {b.id && <code title={`Build ID on ${b.from}`}>#{b.id}</code>}
                  {b.cancellation && <CancellationDetail record={b.cancellation} />}
                </div>
              )}
              {b.timing_ms && <PhaseTimings timing={b.timing_ms} />}
            </div>
          ))}
        </div>
      )}
    </div>
  );
});
