import { fmtGiB } from "../derive";
import { commandCoverage, compilerTotals, diskUsagePct, historyDiskFree, retainedCoverage } from "../problems";
import type { HealthLevel, Snapshot } from "../types";
import { Sparkline } from "./Sparkline";

interface Props {
  snap: Snapshot;
  counts: Partial<Record<HealthLevel, number>>;
  hardProblems: number;
  now: number;
}

/**
 * Headline KPIs and the trend sparklines — pure presentation, no state. Kept
 * out of App so the orchestrator stays readable; values are recomputed from
 * the snapshot on each snapshot change, which is nanoseconds against a
 * 96-point history.
 */
export function Overview({ snap, counts, hardProblems, now }: Props) {
  const t = snap.totals;
  const survey = compilerTotals(snap.dispatchers, now);
  const attention = (counts.critical ?? 0) + (counts.warn ?? 0) + (counts.offline ?? 0);
  const { reporting, complete, remote, local, unknown } = retainedCoverage(snap.dispatchers);
  const commands = commandCoverage(snap.dispatchers);
  const diskUsedPct = diskUsagePct(t);
  const last = snap.history.length > 0 ? snap.history[snap.history.length - 1] : null;
  const times = snap.history.map((h) => h.t);
  const diskHistory = snap.history.map((h) => historyDiskFree(h, snap));

  return (
    <>
      <section className="kpis">
        <div className="kpi" style={{ ["--kpi-accent" as string]: "var(--accent)" }}>
          <div className="kpi-label">Workers</div>
          <div className="kpi-value">{t.workers}</div>
          <div className="kpi-sub">
            {counts.healthy ?? 0} healthy · {counts.busy ?? 0} busy
          </div>
        </div>
        <div
          className="kpi"
          style={{ ["--kpi-accent" as string]: attention > 0 ? "var(--warn)" : "var(--ok)" }}
        >
          <div className="kpi-label">Needs attention</div>
          <div className="kpi-value">{attention}</div>
          <div className="kpi-sub">
            {counts.critical ?? 0} critical · {counts.warn ?? 0} warn · {counts.offline ?? 0}{" "}
            offline
          </div>
        </div>
        <div className="kpi" style={{ ["--kpi-accent" as string]: "var(--busy)" }}>
          <div className="kpi-label">Build slots</div>
          <div className="kpi-value">
            {t.slots_used}
            <span className="unit">/ {t.slots}</span>
          </div>
          <div className="kpi-sub">
            {t.active_builds} active build{t.active_builds === 1 ? "" : "s"}
          </div>
        </div>
        <div
          className="kpi"
          style={{ ["--kpi-accent" as string]: hardProblems > 0 ? "var(--crit)" : "var(--ok)" }}
        >
          <div className="kpi-label">Dev machines</div>
          <div className="kpi-value">
            {t.dispatchers_remote_ready}
            <span className="unit">/ {t.dispatchers_reachable}</span>
          </div>
          <div className="kpi-sub">
            remote-ready of {t.dispatchers_total} configured
            {(t.dispatchers_hook_missing ?? 0) > 0 && (
              <span style={{ color: "var(--crit)" }}>
                {" "}
                · {t.dispatchers_hook_missing} hook missing
              </span>
            )}
          </div>
        </div>
        <div className="kpi" style={{ ["--kpi-accent" as string]: "var(--accent)" }}>
          <div className="kpi-label">Offloaded commands</div>
          <div className="kpi-value">{commands.pct == null ? "—" : `${commands.pct}%`}</div>
          <div className="kpi-sub">
            {commands.reporting > 0 && (
              <>{commands.answered} of {commands.owed} in 24 h · {commands.ran_here} ran locally · </>
            )}
            {commands.reporting}/{snap.dispatchers.length} dispatchers reporting
          </div>
        </div>
        <div
          className="kpi"
          style={{ ["--kpi-accent" as string]: "var(--accent)" }}
        >
          <div className="kpi-label">Retained records by location</div>
          <div className="kpi-value">{reporting ? remote + local + unknown : "—"}</div>
          <div className="kpi-sub">
            {reporting > 0 && <>{remote} remote · {local} local · </>}
            {unknown > 0 && <>{unknown} unknown · </>}
            {reporting}/{snap.dispatchers.length} dispatchers reporting
            {complete < reporting && <> · {reporting - complete} partial</>}
            {(survey.local_builds_running ?? 0) > 0 && (
              <span style={{ color: "var(--crit)" }}>
                {" "}
                · {survey.local_builds_running} unmanaged compiler{" "}
                {survey.local_builds_running === 1 ? "process" : "processes"}
              </span>
            )}
            {survey.compiler_surveys_known < survey.compiler_surveys_total && (
              <> · compiler scans {survey.compiler_surveys_known}/{survey.compiler_surveys_total}</>
            )}
          </div>
        </div>
        <div
          className="kpi"
          style={{
            ["--kpi-accent" as string]:
              diskUsedPct == null
                ? "var(--border)"
                : diskUsedPct >= 88
                  ? "var(--warn)"
                  : "var(--ok)",
          }}
        >
          <div className="kpi-label">Disk free</div>
          <div className="kpi-value">{diskUsedPct == null ? "—" : fmtGiB(t.disk_free_gb)}</div>
          <div className="kpi-sub">
            {diskUsedPct != null
              ? `${diskUsedPct.toFixed(0)}% of ${fmtGiB(t.disk_total_gb)} used${
                  t.disk_reporting_workers != null && t.disk_reporting_workers < t.workers
                    ? ` (${t.disk_reporting_workers}/${t.workers} reporting)`
                    : ""
                }`
              : "no disk telemetry"}
          </div>
        </div>
      </section>

      {snap.history.length > 1 && last && (
        <section className="section">
          <div className="section-head">
            <h2>Trend</h2>
            <span className="count-pill">{snap.history.length} snapshots</span>
          </div>
          <div className="trend-grid">
            <div className="kpi" style={{ ["--kpi-accent" as string]: "var(--busy)" }}>
              <div className="kpi-label">Slots in use</div>
              <div className="kpi-value">{last.slots_used}</div>
              <Sparkline
                values={snap.history.map((h) => h.slots_used)}
                times={times}
                now={now}
                stroke="var(--busy)"
                label="slots in use over time"
              />
            </div>
            <div className="kpi" style={{ ["--kpi-accent" as string]: "var(--ok)" }}>
              <div className="kpi-label">Disk free</div>
              <div className="kpi-value">{fmtGiB(diskHistory.at(-1))}</div>
              <Sparkline
                values={diskHistory}
                times={times}
                now={now}
                format={(n, i) => {
                  const { disk_reporting_workers: count, workers } = snap.history[i];
                  return count != null && count < workers
                    ? `${fmtGiB(n)} · ${count}/${workers} reporting`
                    : fmtGiB(n);
                }}
                stroke="var(--ok)"
                label="fleet disk free over time"
              />
            </div>
            <div className="kpi" style={{ ["--kpi-accent" as string]: "var(--accent)" }}>
              <div className="kpi-label">Retained remote records</div>
              <div className="kpi-value">{last.builds_remote}</div>
              <Sparkline
                values={snap.history.map((h) => h.builds_remote)}
                times={times}
                now={now}
                stroke="var(--accent)"
                label="retained remote records at each snapshot"
              />
            </div>
          </div>
        </section>
      )}
    </>
  );
}
