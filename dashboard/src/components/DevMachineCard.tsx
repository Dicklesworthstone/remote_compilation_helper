import { fmtDuration, fmtUptime } from "../derive";
import { activeCounts, compilerSurvey } from "../problems";
import type { DispatcherView } from "../types";

interface Props {
  d: DispatcherView;
  now: number;
  onOpen: (id: string) => void;
}

/**
 * A dev machine — a box that RUNS rch and dispatches builds. The headline is
 * the remote/local split, because a dev box that has quietly stopped offloading
 * looks perfectly healthy on every other surface.
 */
export function DevMachineCard({ d, now, onOpen }: Props) {
  const s = d.build_stats;
  const active = activeCounts(d);
  const survey = compilerSurvey(d, now);
  const { remotePct, scope, remote, local, unknown, total, complete } = d.records;
  const counts = `${remote} remote, ${local} local, ${unknown} unknown`;
  const cls = remotePct == null ? "off" : remotePct < 50 ? "crit" : remotePct < 80 ? "warn" : "ok";

  return (
    <button
      className="wcard"
      onClick={() => onOpen(d.id)}
      title={`View details for dev machine ${d.id}`}
    >
      <div className="wcard-top">
        <span className="wname">{d.id}</span>
        <span className={`pill dev-${d.level}`}>{d.level}</span>
        <span style={{ flex: 1 }} />
        {d.daemon?.version && <span className="metric-value">v{d.daemon.version}</span>}
      </div>
      <div className="whost">
        {d.reachable
          ? `${d.daemon?.workers_healthy ?? "—"}/${d.daemon?.workers_total ?? "—"} workers · up ${fmtUptime(d.daemon?.uptime_secs ?? null)}`
          : "unreachable"}
      </div>

      <div className="metrics">
        <div className="metric">
          <span className="metric-label">{scope ?? "records"}</span>
          <span
            className="bar"
            role={remotePct == null ? "presentation" : "meter"}
            aria-label={remotePct == null ? undefined : `${scope} build records`}
            aria-valuenow={remotePct == null ? undefined : remote}
            aria-valuemin={remotePct == null ? undefined : 0}
            aria-valuemax={remotePct == null ? undefined : total}
            aria-valuetext={remotePct == null ? undefined : counts}
          >
            <i className={cls} style={{ width: `${remotePct ?? 0}%` }} />
          </span>
          <span className="metric-value" title={scope ? counts : "History unavailable"}>
            {!scope ? "unavailable" : !total && complete ? "no records" :
              `${remote}R / ${local}L${unknown ? ` / ${unknown}?` : complete ? "" : " · partial"}`}
          </span>
        </div>
        <div className="metric">
          <span className="metric-label">slots</span>
          <span className="bar" role="presentation">
            <i
              className={d.active_builds > 0 ? "busy" : "off"}
              style={{
                width: `${
                  d.daemon?.slots_total
                    ? (
                        (d.daemon.slots_total - (d.daemon.slots_available ?? 0)) /
                          d.daemon.slots_total
                      ) * 100
                    : 0
                }%`,
              }}
            />
          </span>
          <span className="metric-value">
            {d.daemon?.slots_available ?? "—"}/{d.daemon?.slots_total ?? "—"} free
          </span>
        </div>
      </div>

      <div style={{ marginTop: 10, fontSize: 12, color: "var(--text-dim)" }}>{d.levelReason}</div>

      {d.active_builds + d.queued_builds > 0 && (
        <div style={{ marginTop: 6, fontSize: 12, color: "var(--busy)" }}>
          {d.active_builds} active · {d.queued_builds} queued
        </div>
      )}

      {d.remediation_hints.length > 0 && (
        <div style={{ marginTop: 8, fontSize: 11.5, color: "var(--warn)" }}>
          {d.remediation_hints.length} remediation hint
          {d.remediation_hints.length === 1 ? "" : "s"}
        </div>
      )}

      {/* Interception flags: the three ways a box quietly goes local. Only
          shown when KNOWN bad — an unanswered probe is unknown, not a flag. */}
      {(d.hook?.claude_code === false ||
        d.shim?.installed === false ||
        d.shim?.up_to_date === false ||
        d.shim?.on_path === false ||
        (survey.count ?? 0) > 0 ||
        (d.doctor?.failed ?? 0) > 0 ||
        active.hook_dead > 0 || active.stalled > 0 || (d.reachable && !active.complete)) && (
        <div className="card-flags">
          {d.hook?.claude_code === false && <span className="pill critical">hook missing</span>}
          {d.shim?.installed === false && <span className="pill warn">shim missing</span>}
          {d.shim?.installed === true &&
            (d.shim.up_to_date === false || d.shim.on_path === false) && (
              <span className="pill warn">shim stale</span>
            )}
          {(survey.count ?? 0) > 0 && (
            <span className="pill critical">
              {survey.count} unmanaged compiler {survey.count === 1 ? "process" : "processes"}
            </span>
          )}
          {(d.doctor?.failed ?? 0) > 0 && (
            <span className="pill critical">doctor: {d.doctor!.failed} failed</span>
          )}
          {active.hook_dead > 0 && (
            <span className="pill critical">{active.hook_dead} with dead hooks</span>
          )}
          {active.stalled > 0 && (
            <span className="pill warn">{active.stalled} stalled</span>
          )}
          {d.reachable && !active.complete && (
            <span className="pill warn">partial build data</span>
          )}
        </div>
      )}

      {s && s.avg_duration_ms != null && s.total > 0 && (
        <div className="tags">
          <span className="tag">retained avg {fmtDuration(s.avg_duration_ms)}</span>
          {s.failure > 0 && <span className="tag os">{s.failure} retained failures</span>}
        </div>
      )}
    </button>
  );
}
