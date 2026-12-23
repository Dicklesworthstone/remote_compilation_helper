import { useState } from "react";
import { fmtAge, fmtGiB } from "../derive";
import { mountLabel } from "../problems";
import type { DispatcherView, WorkerView } from "../types";
import { RecentBuilds } from "./DevMachineDrawer";
import { useDialog } from "./useDialog";

interface Props {
  w: WorkerView | null;
  devs: DispatcherView[];
  snapshotMs: number;
  onClose: () => void;
  /** Cross-link: open the named dev machine's drawer. */
  onOpenDev: (id: string) => void;
}

function Row({ k, v }: { k: string; v: React.ReactNode }) {
  return (
    <div className="kv">
      <dt>{k}</dt>
      <dd>{v ?? "—"}</dd>
    </div>
  );
}

export function WorkerDrawer({ w, devs, snapshotMs, onClose, onOpenDev }: Props) {
  const { ref, onCancel, onClick, onKeyDown } = useDialog(w != null, onClose);
  const [copied, setCopied] = useState<string | null>(null);

  const c = w?.caps;
  const p = w?.pressure;
  const fails = w?.failure_history ?? [];
  const sshTarget = w?.host ? `ssh ${w.user ? `${w.user}@` : ""}${w.host}` : null;

  // Early return AFTER all hooks: a closed drawer must unmount its <dialog>.
  // A closed native dialog stays in the DOM (display:none), and tests plus the
  // padding-click guard assert on its removal — early return keeps them honest.
  if (!w || !c || !p) return null;

  const trigger = mountLabel(p.mounts_v1?.trigger);
  const build = mountLabel(p.mounts_v1?.build);
  const tightest = mountLabel(p.mounts_v1?.tightest);
  const tmp = mountLabel(c.tmp_disk_mount);
  const capacity = p.disk_source === "build" ? build : p.disk_source === "tightest" ? tightest : null;

  return (
    <dialog
      ref={ref}
      className="drawer"
      aria-label={w ? `${w.id} details` : "Worker details"}
      onCancel={onCancel}
      onClick={onClick}
      onKeyDown={onKeyDown}
    >
      <div className="drawer-head">
        <h3>{w.id}</h3>
        <span className={`pill ${w.health}`}>{w.health}</span>
        <span style={{ flex: 1 }} />
        <button className="icon-btn" onClick={onClose}>
          Close
        </button>
      </div>
      <div className="drawer-host">
        <span>
          {w.user ? `${w.user}@` : ""}
          {w.host ?? "—"}
        </span>
        {sshTarget && (
          <button
            className="link"
            onClick={() => {
              navigator.clipboard
                ?.writeText(sshTarget)
                .then(() => setCopied("ssh"))
                .catch(() => setCopied(null));
              setTimeout(() => setCopied(null), 1500);
            }}
            title="Copy the ssh command"
          >
            {copied === "ssh" ? "copied ✓" : "copy ssh"}
          </button>
        )}
        <button
          className="link"
          onClick={() => {
            navigator.clipboard
              ?.writeText(`rch workers probe ${w.id}`)
              .then(() => setCopied("probe"))
              .catch(() => setCopied(null));
            setTimeout(() => setCopied(null), 1500);
          }}
          title="Copy the probe command"
        >
          {copied === "probe" ? "copied ✓" : "copy probe"}
        </button>
      </div>

      <div className="kv-group">
        <h4>Status</h4>
        <dl style={{ margin: 0 }}>
          <Row k="Assessment" v={w.healthReason} />
          <Row k="rch status" v={w.status ?? "—"} />
          <Row k="Circuit" v={w.circuit_state ?? "—"} />
          <Row k="Slots in use" v={`${w.used_slots ?? 0} / ${w.total_slots ?? "—"}`} />
          <Row k="Consecutive failures" v={w.consecutive_failures} />
          <Row k="Last error" v={w.last_error ?? "none"} />
          <Row k="Last seen" v={fmtAge(w.staleSeconds)} />
          <Row k="Seen by" v={w.seen_by?.length ? w.seen_by.join(", ") : "—"} />
          <Row k="Probe latency" v={w.latency_ms != null ? `${w.latency_ms.toFixed(0)} ms` : "—"} />
          <Row k="SpeedScore" v={w.speed != null ? w.speed.toFixed(1) : "—"} />
        </dl>
        {fails.length > 0 && (
          <div className="fail-strip" title="recent probe outcomes, oldest first">
            {fails.map((ok, i) => (
              <i key={i} className={ok ? "ok" : "bad"} />
            ))}
          </div>
        )}
      </div>

      <div className="kv-group">
        <h4>Pressure</h4>
        <dl style={{ margin: 0 }}>
          <Row k="State" v={p.state ?? "—"} />
          <Row k="Reason" v={p.reason ?? "—"} />
          {trigger && <Row k="Pressure trigger" v={trigger} />}
          <Row k="Disk scope" v={p.disk_source === "build" ? "build filesystem" : p.disk_source === "tightest" ? "lowest free ratio" : "not reported"} />
          {capacity && <Row k="Capacity mount" v={capacity} />}
          <Row k="Disk free" v={fmtGiB(p.disk_free_gb, 1)} />
          <Row k="Disk total" v={fmtGiB(p.disk_total_gb, 1)} />
          <Row k="Disk used" v={w.diskUsedPct != null ? `${w.diskUsedPct.toFixed(1)}%` : "—"} />
          {p.disk_source !== "build" && build && <Row k="Build mount" v={build} />}
          {p.disk_source !== "tightest" && tightest && <Row k="Lowest free % on" v={tightest} />}
          {p.disk_source === "build" && (p.tightest_disk_free_gb != null || p.tightest_disk_total_gb != null) && (
            <Row k="Tightest free / total" v={`${fmtGiB(p.tightest_disk_free_gb, 1)} / ${fmtGiB(p.tightest_disk_total_gb, 1)}`} />
          )}
          {tmp && <Row k="/tmp probe mount" v={tmp} />}
          {(c.tmp_disk_free_gb != null || c.tmp_disk_total_gb != null) && (
            <Row k="/tmp probe free / total" v={`${fmtGiB(c.tmp_disk_free_gb, 1)} / ${fmtGiB(c.tmp_disk_total_gb, 1)}`} />
          )}
          <Row
            k="Disk IO util"
            v={p.disk_io_util_pct != null ? `${p.disk_io_util_pct.toFixed(0)}%` : "—"}
          />
          <Row
            k="Memory pressure"
            v={p.memory_pressure != null ? `${p.memory_pressure.toFixed(1)}%` : "—"}
          />
          <Row
            k="Telemetry"
            v={
              p.telemetry_age_secs != null
                ? `${p.telemetry_age_secs}s old${p.telemetry_fresh === false ? " (STALE)" : ""}`
                : "—"
            }
          />
        </dl>
      </div>

      <div className="kv-group">
        <h4>Capacity</h4>
        <dl style={{ margin: 0 }}>
          <Row k="CPU cores" v={c.num_cpus ?? "—"} />
          <Row
            k="Load (1/5/15m)"
            v={
              c.load_avg_1 != null
                ? `${c.load_avg_1.toFixed(2)} / ${c.load_avg_5?.toFixed(2) ?? "—"} / ${c.load_avg_15?.toFixed(2) ?? "—"}`
                : "—"
            }
          />
          <Row k="Load per core" v={w.loadPerCore != null ? `${w.loadPerCore.toFixed(2)}×` : "—"} />
          <Row k="x86-64 level" v={c.cpu_microarch_level ? `v${c.cpu_microarch_level}` : "—"} />
          <Row
            k="Projects root"
            v={c.projects_root_ok == null ? "—" : c.projects_root_ok ? "ok" : "UNHEALTHY"}
          />
        </dl>
      </div>

      {w.slots_by_dispatcher && Object.keys(w.slots_by_dispatcher).length > 0 && (
        <div className="kv-group">
          <h4>Slots per dev machine</h4>
          <p className="note">
            Each dispatcher reports its own used and total slots. A pinned-only reservation
            requires an explicit pin from that machine. Select a machine to see its pool.
          </p>
          <dl style={{ margin: 0 }}>
            {Object.entries(w.slots_by_dispatcher).map(([id, s]) => (
              <button key={id} className="kv kv-link" onClick={() => onOpenDev(id)}>
                <span className="kv-k">
                  {id}{s.hold && ` · ${s.hold.replace("_", " ")}`}
                  {s.growth_cap && <>
                    <br />
                    {s.growth_cap.max_build_growth_gib} GiB growth cap per build ({s.growth_cap.source})
                  </>}
                </span>
                <span className="kv-v">
                  {s.used ?? "—"} / {s.total ?? "—"} ›
                </span>
              </button>
            ))}
          </dl>
        </div>
      )}

      <div className="kv-group">
        <h4>Toolchains</h4>
        <dl style={{ margin: 0 }}>
          <Row k="rustc" v={c.rustc_version ?? "—"} />
          <Row k="bun" v={c.bun_version ?? "—"} />
          <Row k="node" v={c.node_version ?? "—"} />
          <Row k="go" v={c.go_version?.replace(/^go version /, "") ?? "—"} />
          <Row k="zig" v={c.zig_version ?? "—"} />
        </dl>
      </div>

      <RecentBuilds workerId={w.id} devs={devs} snapshotMs={snapshotMs} onOpen={onOpenDev} />
    </dialog>
  );
}
