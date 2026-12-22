import { useId, useState } from "react";

interface Props {
  /** A missing observation occupies its time slot and breaks the line. */
  values: (number | null)[];
  /** Snapshot timestamps (ISO) matching `values` — enables the "when" in the hover tip. */
  times?: string[];
  /** Shared reader clock (epoch ms) from App so hover ages agree with the rest of the page. */
  now?: number;
  format?: (n: number, index: number) => string;
  /** Draw the area under the line as well as the stroke. */
  filled?: boolean;
  stroke?: string;
  label?: string;
}

/**
 * Dependency-free sparkline. A charting library would be ~40x the bytes for one
 * polyline, and this way the colours are the same CSS tokens as everything else.
 * Hovering shows the value (and age, when `times` is given) at the nearest point.
 */
export function Sparkline({
  values,
  times,
  now,
  format,
  filled = true,
  stroke = "var(--accent)",
  label,
}: Props) {
  // useId, not a hash of the data: two sparklines whose first value and length
  // happen to match would otherwise share one gradient element. Hooks must run
  // unconditionally, so these sit above the early return.
  const id = useId();
  const [hover, setHover] = useState<number | null>(null);
  if (values.length < 2) {
    return (
      <div className="empty" style={{ padding: 16 }}>
        not enough history yet
      </div>
    );
  }
  const w = 100;
  const h = 30;
  const known = values.filter((v): v is number => v != null && Number.isFinite(v));
  if (!known.length) return <div className="empty" style={{ padding: 16 }}>no readings</div>;
  const min = Math.min(...known);
  const max = Math.max(...known);
  const span = max - min || 1;
  const pts = values.map((v, i) => {
    if (v == null || !Number.isFinite(v)) return null;
    const x = (i / (values.length - 1)) * w;
    const y = h - ((v - min) / span) * (h - 4) - 2;
    return [x, y] as const;
  });
  // Close the fill at each gap too, or the area implies continuous data.
  const lines: string[] = [];
  const areas: string[] = [];
  const singletons: { i: number; x: number; y: number }[] = [];
  let segment: string[] = [];
  let firstX = "";
  pts.forEach((point, i) => {
    if (!point) return;
    const [x, y] = point;
    if (!segment.length && !pts[i + 1]) {
      singletons.push({ i, x, y });
      return;
    }
    if (!segment.length) firstX = x.toFixed(2);
    segment.push(`${segment.length ? "L" : "M"}${x.toFixed(2)},${y.toFixed(2)}`);
    if (!pts[i + 1]) {
      const line = segment.join(" ");
      lines.push(line);
      areas.push(`${line} L${x.toFixed(2)},${h} L${firstX},${h} Z`);
      segment = [];
    }
  });
  const selected = hover == null ? null : pts[hover];

  const hoverTip = (() => {
    if (hover == null || hover >= values.length) return null;
    const v = values[hover];
    const when = times?.[hover] ? Date.parse(times[hover]) : NaN;
    const clock = now ?? Date.now();
    const ago = Number.isFinite(when) ? ` · ${fmtAgo(clock - when)}` : "";
    const reading = v == null || !Number.isFinite(v) ? "no reading" : format ? format(v, hover) : String(v);
    return `${reading}${ago}`;
  })();

  return (
    <div
      className="spark-wrap"
      onPointerMove={(e) => {
        const rect = e.currentTarget.getBoundingClientRect();
        const frac = Math.min(1, Math.max(0, (e.clientX - rect.left) / rect.width));
        setHover(Math.round(frac * (values.length - 1)));
      }}
      onPointerLeave={() => setHover(null)}
    >
      <svg
        className="spark"
        viewBox={`0 0 ${w} ${h}`}
        preserveAspectRatio="none"
        role="img"
        aria-label={label ?? "trend"}
      >
        <defs>
          <linearGradient id={id} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={stroke} stopOpacity="0.30" />
            <stop offset="100%" stopColor={stroke} stopOpacity="0" />
          </linearGradient>
        </defs>
        {filled && areas.length > 0 && <path d={areas.join(" ")} fill={`url(#${id})`} />}
        <path
          d={lines.join(" ")}
          fill="none"
          stroke={stroke}
          strokeWidth="1.5"
          vectorEffect="non-scaling-stroke"
          strokeLinejoin="round"
          strokeLinecap="round"
        />
        {singletons.map(({ i, x, y }) => (
          <circle key={i} cx={x} cy={y} r="1" fill={stroke} />
        ))}
        {selected && (
          <circle
            cx={selected[0]}
            cy={selected[1]}
            r="2"
            fill={stroke}
            vectorEffect="non-scaling-stroke"
          />
        )}
      </svg>
      {hoverTip && <div className="spark-tip">{hoverTip}</div>}
    </div>
  );
}

function fmtAgo(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)}m ago`;
  if (s < 86400) return `${Math.round(s / 3600)}h ago`;
  return `${Math.round(s / 86400)}d ago`;
}
