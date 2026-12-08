/**
 * The hero's scene: your machine and its agents, the rch hook, and a rack of six workers. Everything that moves comes
 * from the World it is handed; nothing pulses on its own.
 *
 * It paints in two layers. `paintBase` draws what changes only with the size or the mode (the floor, the chrome,
 * every label, the routes) into the canvas underneath. `paintFrame` draws the rest each frame into a smaller canvas
 * laid over the composition: agent tiles, the core meter, slot bays, builds going out and output streaming back.
 */
import { MODEL, type World } from "./storm";

export interface Palette {
  line: string;
  faint: string;
  muted: string;
  soft: string;
  heat: string;
  hot: string;
  amber: string;
  cool: string;
  ok: string;
}

export interface Rect {
  x: number;
  y: number;
  w: number;
  h: number;
}
type Pt = [number, number];

/** Where a value pin hangs: the point it marks, which side of it the pin sits, and the stem between them. */
export interface PinAt {
  x: number;
  y: number;
  place: "above" | "below" | "right";
  align: "end" | "center";
  stem: number;
  hide?: boolean;
}
/** In order of importance: when two would overlap, the later one is left out. */
export const PIN_NAMES = ["hook", "cpu", "worker"] as const;
export type PinName = (typeof PIN_NAMES)[number];

interface Blade {
  r: Rect;
  entry: Pt;
  led: Pt;
  bays: Rect[];
  cells: Rect[];
}

export interface Geometry {
  W: number;
  H: number;
  tall: boolean;
  s: number;
  /** The part of the scene the copy and the console leave open. */
  free: Rect;
  /** The part of the scene the frame layer covers. */
  clip: Rect;
  machine: Rect;
  head: number;
  tiles: Rect[];
  meterY: number;
  bars: Rect[];
  port: Pt;
  hub: Pt;
  hubR: number;
  rack: Rect;
  blades: Blade[];
  pins: Record<PinName, PinAt>;
}

const mono = '"JetBrains Mono", ui-monospace, monospace';
const sans = "Inter, ui-sans-serif, system-ui, sans-serif";
const clamp = (v: number, a: number, b: number) => Math.min(b, Math.max(a, v));

/** True for the phone composition: the machine above, the rack below. */
export const isTall = (W: number, H: number) => W < 560 || W / H < 0.9;

/**
 * Lays the composition out in `free`, the part of a W × H scene that the copy and the console leave open. A tall box
 * gets the phone composition, centred in the whole box.
 */
export function layout(W: number, H: number, free: Rect): Geometry {
  return isTall(W, H) ? tallLayout(W, H) : wideLayout(W, H, free);
}

function wideLayout(W: number, H: number, free: Rect): Geometry {
  // The composition at scale 1: machine, gap, hub, gap, rack; with room above and below for pins.
  const CW = 660;
  const CH = 505;
  const s = clamp(Math.min(free.w / CW, free.h / CH), 0.6, 1.45);
  const u = (v: number) => v * s;
  const ox = free.x + Math.max(0, free.w - CW * s) * 0.55;
  const oy = free.y + Math.max(0, free.h - CH * s) / 2;
  const cy = oy + (CH * s) / 2;

  const mw = u(290);
  const head = u(30);
  const pad = u(14);
  const cols = 6;
  const rows = MODEL.agents / cols;
  const gx = u(7);
  const gy = u(7);
  const tw = (mw - 2 * pad - (cols - 1) * gx) / cols;
  const th = u(24);
  const gridH = rows * th + (rows - 1) * gy;
  const mh = head + u(12) + gridH + u(16) + u(12) + u(6) + u(30) + pad;
  const machine = { x: ox, y: cy - mh / 2, w: mw, h: mh };
  const tiles = grid(machine.x + pad, machine.y + head + u(12), cols, tw, th, gx, gy);
  const meterY = machine.y + head + u(12) + gridH + u(16);
  const bars = meter(machine.x + pad, meterY + u(18), mw - 2 * pad, u(30), u(3));

  const hub: Pt = [machine.x + mw + u(64), cy];
  const hubR = u(17);
  const bladeH = u(56);
  const bgap = u(9);
  const rackH = MODEL.workers * bladeH + (MODEL.workers - 1) * bgap;
  const rack = { x: hub[0] + u(70), y: cy - rackH / 2, w: u(236), h: rackH };
  const blades = Array.from({ length: MODEL.workers }, (_, i): Blade => {
    const r = { x: rack.x, y: rack.y + i * (bladeH + bgap), w: rack.w, h: bladeH };
    const inner = r.w - u(20);
    const bw = (inner - 2 * u(6)) / MODEL.slots;
    const cw = (inner - 23 * u(2)) / 24;
    return {
      r,
      entry: [r.x, r.y + r.h / 2],
      led: [r.x + u(13), r.y + u(13)],
      bays: Array.from({ length: MODEL.slots }, (_, k) => ({ x: r.x + u(10) + k * (bw + u(6)), y: r.y + u(24), w: bw, h: u(17) })),
      cells: Array.from({ length: 24 }, (_, k) => ({ x: r.x + u(10) + k * (cw + u(2)), y: r.y + u(46), w: cw, h: u(4) })),
    };
  });

  const pins: Record<PinName, PinAt> = {
    hook: { x: hub[0], y: hub[1] - hubR - u(3), place: "above", align: "end", stem: hub[1] - hubR - u(3) - (machine.y - u(18)) },
    cpu: { x: machine.x + mw - u(18), y: machine.y + mh + u(2), place: "below", align: "end", stem: u(14) },
    worker: { x: rack.x + rack.w - u(28), y: rack.y + rackH + u(2), place: "below", align: "end", stem: u(14) },
  };
  const m = u(40);
  const clip = bound(W, H, machine.x - m, rack.y - m, rack.x + rack.w + m, rack.y + rackH + m, machine);
  return { W, H, tall: false, s, free, clip, machine, head, tiles, meterY, bars, port: [machine.x + mw, cy], hub, hubR, rack, blades, pins };
}

/** The phone composition's size at scale 1; the hero's scene box keeps this shape below 640px. */
export const TALL = { w: 390, h: 490 };

function tallLayout(W: number, H: number): Geometry {
  const s = Math.min(W / TALL.w, H / TALL.h);
  const u = (v: number) => v * s;
  const ox = (W - TALL.w * s) / 2;
  const oy = (H - TALL.h * s) / 2;

  const mw = u(366);
  const head = u(26);
  const pad = u(12);
  const cols = 8;
  const rows = MODEL.agents / cols;
  const gx = u(5);
  const gy = u(5);
  const tw = (mw - 2 * pad - (cols - 1) * gx) / cols;
  const th = u(22);
  const gridH = rows * th + (rows - 1) * gy;
  const mh = head + u(10) + gridH + u(12) + u(10) + u(5) + u(18) + pad;
  const machine = { x: ox + u(12), y: oy + u(40), w: mw, h: mh };
  const tiles = grid(machine.x + pad, machine.y + head + u(10), cols, tw, th, gx, gy);
  const meterY = machine.y + head + u(10) + gridH + u(12);
  const bars = meter(machine.x + pad, meterY + u(15), mw - 2 * pad, u(18), u(2.5));

  const hub: Pt = [machine.x + u(24), machine.y + mh + u(44)];
  const hubR = u(13);
  const bladeH = u(26);
  const bgap = u(6);
  const rackH = MODEL.workers * bladeH + (MODEL.workers - 1) * bgap;
  const rx = hub[0] + u(32);
  const rack = { x: rx, y: hub[1] + u(34), w: machine.x + mw - rx, h: rackH };
  const blades = Array.from({ length: MODEL.workers }, (_, i): Blade => {
    const r = { x: rack.x, y: rack.y + i * (bladeH + bgap), w: rack.w, h: bladeH };
    const x0 = r.x + u(40);
    const inner = r.x + r.w - u(8) - x0;
    const bw = (inner - 2 * u(5)) / MODEL.slots;
    const cw = (inner - 23 * u(1.5)) / 24;
    return {
      r,
      entry: [r.x, r.y + r.h / 2],
      led: [r.x + u(10), r.y + r.h / 2],
      bays: Array.from({ length: MODEL.slots }, (_, k) => ({ x: x0 + k * (bw + u(5)), y: r.y + u(5), w: bw, h: u(11) })),
      cells: Array.from({ length: 24 }, (_, k) => ({ x: x0 + k * (cw + u(1.5)), y: r.y + u(19), w: cw, h: u(2.5) })),
    };
  });

  const pins: Record<PinName, PinAt> = {
    // Between the machine and the rack, beside the hub.
    hook: { x: hub[0] + hubR, y: (machine.y + mh + rack.y) / 2, place: "right", align: "center", stem: u(10) },
    cpu: { x: machine.x + mw - u(18), y: machine.y - u(2), place: "above", align: "end", stem: u(8) },
    worker: { x: 0, y: 0, place: "below", align: "end", stem: 0, hide: true },
  };
  const m = u(24);
  const clip = bound(W, H, machine.x - m, machine.y - m, machine.x + mw + m, rack.y + rackH + m, machine);
  return { W, H, tall: true, s, free: { x: 0, y: 0, w: W, h: H }, clip, machine, head, tiles, meterY, bars, port: [hub[0], machine.y + mh], hub, hubR, rack, blades, pins };
}

const grid = (x0: number, y0: number, cols: number, tw: number, th: number, gx: number, gy: number) =>
  Array.from({ length: MODEL.agents }, (_, i) => ({ x: x0 + (i % cols) * (tw + gx), y: y0 + Math.floor(i / cols) * (th + gy), w: tw, h: th }));

function meter(x0: number, y: number, w: number, h: number, gap: number) {
  const bw = (w - gap * (MODEL.cores - 1)) / MODEL.cores;
  return Array.from({ length: MODEL.cores }, (_, i) => ({ x: x0 + i * (bw + gap), y, w: bw, h }));
}

/** The frame layer's box, in whole pixels and inside the scene. */
function bound(W: number, H: number, x0: number, y0: number, x1: number, y1: number, machine: Rect) {
  const l = Math.max(0, Math.floor(Math.min(x0, machine.x - 40)));
  const t = Math.max(0, Math.floor(y0));
  const r = Math.min(W, Math.ceil(x1));
  const b = Math.min(H, Math.ceil(y1));
  return { x: l, y: t, w: Math.max(1, r - l), h: Math.max(1, b - t) };
}

/* ---------- Routes ---------- */

/**
 * A route sampled at even distances, so a packet moves at one speed along it. `portAt` and `hubAt` are how far along
 * it leaves the machine and passes the hub.
 */
interface Path {
  xy: Float32Array;
  portAt: number;
  hubAt: number;
}
const SAMPLES = 64;

function route(G: Geometry, agent: number, worker: number): Path {
  const tile = G.tiles[agent]!;
  const [tx, ty] = [tile.x + tile.w / 2, tile.y + tile.h / 2];
  const [px, py] = G.port;
  const [hx, hy] = G.hub;
  const [ex, ey] = G.blades[worker]!.entry;
  const pts: number[] = [];
  const quad = (ax: number, ay: number, cx: number, cy: number, bx: number, by: number, n: number) => {
    for (let i = 0; i < n; i++) {
      const t = i / n;
      pts.push((1 - t) ** 2 * ax + 2 * (1 - t) * t * cx + t * t * bx, (1 - t) ** 2 * ay + 2 * (1 - t) * t * cy + t * t * by);
    }
  };
  const cube = (ax: number, ay: number, c1x: number, c1y: number, c2x: number, c2y: number, bx: number, by: number, n: number) => {
    for (let i = 0; i <= n; i++) {
      const t = i / n;
      const k = 1 - t;
      pts.push(k ** 3 * ax + 3 * k * k * t * c1x + 3 * k * t * t * c2x + t ** 3 * bx, k ** 3 * ay + 3 * k * k * t * c1y + 3 * k * t * t * c2y + t ** 3 * by);
    }
  };
  // Out of the tile to the machine's port, along the trunk to the hub, then on to the worker.
  if (G.tall) quad(tx, ty, tx, py - (py - ty) * 0.15, px, py, 16);
  else quad(tx, ty, tx + (px - tx) * 0.7, ty, px, py, 16);
  const portIndex = pts.length / 2;
  for (let i = 0; i < 6; i++) pts.push(px + ((hx - px) * i) / 6, py + ((hy - py) * i) / 6);
  const hubIndex = pts.length / 2;
  if (G.tall) cube(hx, hy, hx, hy + (ey - hy) * 0.7, hx + (ex - hx) * 0.2, ey, ex, ey, 24);
  else cube(hx, hy, hx + (ex - hx) * 0.5, hy, ex - (ex - hx) * 0.5, ey, ex, ey, 24);

  // Resample by arc length.
  const n = pts.length / 2;
  const acc = new Float64Array(n);
  for (let i = 1; i < n; i++) acc[i] = acc[i - 1]! + Math.hypot(pts[2 * i]! - pts[2 * i - 2]!, pts[2 * i + 1]! - pts[2 * i - 1]!);
  const total = acc[n - 1]! || 1;
  const xy = new Float32Array(SAMPLES * 2);
  let j = 0;
  for (let k = 0; k < SAMPLES; k++) {
    const d = (k / (SAMPLES - 1)) * total;
    while (j < n - 2 && acc[j + 1]! < d) j++;
    const f = (d - acc[j]!) / (acc[j + 1]! - acc[j]! || 1);
    xy[2 * k] = pts[2 * j]! + (pts[2 * j + 2]! - pts[2 * j]!) * f;
    xy[2 * k + 1] = pts[2 * j + 1]! + (pts[2 * j + 3]! - pts[2 * j + 1]!) * f;
  }
  return { xy, portAt: acc[portIndex]! / total, hubAt: acc[hubIndex]! / total };
}

function at(p: Path, u: number, out: Pt) {
  const f = clamp(u, 0, 1) * (SAMPLES - 1);
  const i = Math.min(SAMPLES - 2, Math.floor(f));
  const k = f - i;
  out[0] = p.xy[2 * i]! + (p.xy[2 * i + 2]! - p.xy[2 * i]!) * k;
  out[1] = p.xy[2 * i + 1]! + (p.xy[2 * i + 3]! - p.xy[2 * i + 1]!) * k;
  return out;
}

/* ---------- Sprites: glows drawn once, stamped each frame ---------- */

function sprite(w: number, h: number, dpr: number, draw: (g: CanvasRenderingContext2D) => void) {
  const c = document.createElement("canvas");
  c.width = Math.max(1, Math.ceil(w * dpr));
  c.height = Math.max(1, Math.ceil(h * dpr));
  const g = c.getContext("2d")!;
  g.scale(dpr, dpr);
  draw(g);
  return c;
}

/** A glowing dot: a bright core inside a soft halo `r` across. */
function dot(r: number, rgb: string, dpr: number) {
  return sprite(2 * r, 2 * r, dpr, (g) => {
    const grad = g.createRadialGradient(r, r, 0, r, r, r);
    grad.addColorStop(0, "rgba(255,255,255,1)");
    grad.addColorStop(0.16, `rgba(${rgb},1)`);
    grad.addColorStop(0.34, `rgba(${rgb},0.45)`);
    grad.addColorStop(1, `rgba(${rgb},0)`);
    g.fillStyle = grad;
    g.fillRect(0, 0, 2 * r, 2 * r);
  });
}

/** A glow around a rounded box, hollow in the middle so the box itself stays clear. */
function halo(w: number, h: number, radius: number, blur: number, rgb: string, dpr: number) {
  const m = blur * 1.6;
  return sprite(w + 2 * m, h + 2 * m, dpr, (g) => {
    g.shadowColor = `rgba(${rgb},0.9)`;
    g.shadowBlur = blur * dpr;
    g.lineWidth = 2;
    g.strokeStyle = `rgba(${rgb},0.9)`;
    g.beginPath();
    g.roundRect(m, m, w, h, radius);
    g.stroke();
    g.shadowBlur = 0;
    g.globalCompositeOperation = "destination-out";
    g.beginPath();
    g.roundRect(m + 1.5, m + 1.5, w - 3, h - 3, radius);
    g.fill();
  });
}

export interface Sprites {
  amber: HTMLCanvasElement;
  cool: HTMLCanvasElement;
  spark: HTMLCanvasElement;
  green: HTMLCanvasElement;
  heat: HTMLCanvasElement;
  heatPad: number;
  ring: HTMLCanvasElement;
  cells: HTMLCanvasElement;
  cellSpan: number;
}

export function sprites(G: Geometry, dpr: number): Sprites {
  const u = (v: number) => v * G.s;
  const { machine: M } = G;
  const blur = u(G.tall ? 22 : 34);
  const cell = G.blades[0]!.cells;
  const span = cell[7]!.x + cell[7]!.w - cell[0]!.x;
  return {
    amber: dot(u(9), "255,181,71", dpr),
    cool: dot(u(9), "92,200,255", dpr),
    spark: dot(u(5), "163,226,255", dpr),
    green: dot(u(7), "74,222,128", dpr),
    heat: halo(M.w, M.h, u(16), blur, "255,72,40", dpr),
    heatPad: blur * 1.6,
    ring: sprite(4 * G.hubR, 4 * G.hubR, dpr, (g) => {
      const r = 2 * G.hubR;
      const grad = g.createRadialGradient(r, r, G.hubR * 0.7, r, r, r);
      grad.addColorStop(0, "rgba(255,181,71,0)");
      grad.addColorStop(0.35, "rgba(255,181,71,0.75)");
      grad.addColorStop(1, "rgba(255,181,71,0)");
      g.fillStyle = grad;
      g.fillRect(0, 0, 2 * r, 2 * r);
    }),
    // Eight lit cores: one build's share of a worker.
    cells: sprite(span, cell[0]!.h, dpr, (g) => {
      g.fillStyle = "rgba(92,200,255,0.95)";
      for (let k = 0; k < 8; k++) g.fillRect(cell[k]!.x - cell[0]!.x, 0, cell[k]!.w, cell[k]!.h);
    }),
    cellSpan: span,
  };
}

/* ---------- The base layer ---------- */

function rr(g: CanvasRenderingContext2D, r: Rect, radius: number) {
  g.beginPath();
  g.roundRect(r.x, r.y, r.w, r.h, radius);
}

function wash(g: CanvasRenderingContext2D, x: number, y: number, r: number, rgb: string, a: number) {
  const grad = g.createRadialGradient(x, y, 0, x, y, r);
  grad.addColorStop(0, `rgba(${rgb},${a})`);
  grad.addColorStop(1, `rgba(${rgb},0)`);
  g.fillStyle = grad;
  g.fillRect(x - r, y - r, 2 * r, 2 * r);
}

/** Everything that holds still: drawn on a resize, a change of mode or once the fonts arrive. */
export function paintBase(g: CanvasRenderingContext2D, G: Geometry, remote: boolean, col: Palette) {
  const { W, H, s, machine: M, rack, hub, hubR } = G;
  const u = (v: number) => v * s;
  const px = (v: number, min: number) => `${Math.max(min, u(v)).toFixed(2)}px`;
  // Shadows are measured in the canvas's own pixels, which the transform doesn't reach: scaled by hand, a shadow is the
  // same size in the page at every pixel density (as halo() does for its glow).
  const dpr = g.getTransform().a;
  const shadow = (v: number) => u(v) * dpr;
  g.clearRect(0, 0, W, H);

  /* Light: the fleet glows cool when it has work; the machine's heat is drawn per frame. */
  const cx = (M.x + rack.x + rack.w) / 2;
  const cy = hub[1];
  if (remote) {
    wash(g, rack.x + rack.w / 2, cy, Math.max(rack.h, rack.w) * 0.95, "92,200,255", 0.1);
    wash(g, hub[0], hub[1], u(150), "255,181,71", 0.09);
  }
  wash(g, M.x + M.w / 2, M.y + M.h / 2, Math.max(M.w, M.h) * 0.8, remote ? "92,200,255" : "255,120,60", remote ? 0.05 : 0.06);

  /* The floor: a dot grid that fades out from the composition, drawn a shade at a time. */
  const step = Math.max(18, u(22));
  const reach = Math.hypot(W, H) * 0.62;
  const SHADES = 16;
  const shades: number[][] = Array.from({ length: SHADES }, () => []);
  for (let y = step / 2; y < H; y += step)
    for (let x = step / 2; x < W; x += step) {
      const d = Math.hypot(x - cx, (y - cy) * 1.3) / reach;
      shades[Math.min(SHADES - 1, Math.round(Math.max(0, 1 - d) ** 1.3 * (SHADES - 1)))]!.push(x, y);
    }
  shades.forEach((dots, k) => {
    g.fillStyle = `rgba(196,212,255,${(0.025 + (0.11 * k) / (SHADES - 1)).toFixed(3)})`;
    for (let i = 0; i < dots.length; i += 2) g.fillRect(dots[i]!, dots[i + 1]!, 1.2, 1.2);
  });

  /* Routes. */
  const trunk = remote ? "rgba(255,181,71,0.55)" : "rgba(150,160,184,0.13)";
  const branch = remote ? "rgba(255,181,71,0.3)" : "rgba(150,160,184,0.08)";
  g.lineCap = "round";
  g.lineWidth = Math.max(1.2, u(1.6));
  g.strokeStyle = trunk;
  g.beginPath();
  g.moveTo(G.port[0], G.port[1]);
  g.lineTo(hub[0], hub[1]);
  g.stroke();
  g.lineWidth = Math.max(1, u(1.1));
  g.strokeStyle = branch;
  for (const b of G.blades) {
    const [ex, ey] = b.entry;
    const [hx, hy] = hub;
    g.beginPath();
    g.moveTo(hx, hy);
    if (G.tall) g.bezierCurveTo(hx, hy + (ey - hy) * 0.7, hx + (ex - hx) * 0.2, ey, ex, ey);
    else g.bezierCurveTo(hx + (ex - hx) * 0.5, hy, ex - (ex - hx) * 0.5, ey, ex, ey);
    g.stroke();
  }
  g.lineCap = "butt";

  /* Your machine. */
  g.save();
  g.shadowColor = "rgba(0,0,0,0.7)";
  g.shadowBlur = shadow(40);
  g.shadowOffsetY = shadow(16);
  rr(g, M, u(16));
  const body = g.createLinearGradient(0, M.y, 0, M.y + M.h);
  body.addColorStop(0, "rgba(17,24,41,0.97)");
  body.addColorStop(1, "rgba(8,11,20,0.97)");
  g.fillStyle = body;
  g.fill();
  g.restore();
  if (remote) {
    g.save();
    g.shadowColor = "rgba(92,200,255,0.35)";
    g.shadowBlur = shadow(26);
    rr(g, M, u(16));
    g.strokeStyle = "rgba(92,200,255,0.32)";
    g.lineWidth = 1;
    g.stroke();
    g.restore();
  } else {
    rr(g, { x: M.x + 0.5, y: M.y + 0.5, w: M.w - 1, h: M.h - 1 }, u(16));
    g.strokeStyle = "rgba(196,212,255,0.16)";
    g.lineWidth = 1;
    g.stroke();
  }
  // Window chrome.
  const ch = G.head - u(7);
  g.fillStyle = "rgba(196,212,255,0.035)";
  g.beginPath();
  g.roundRect(M.x + 1, M.y + 1, M.w - 2, ch, [u(15), u(15), 0, 0]);
  g.fill();
  g.fillStyle = "rgba(196,212,255,0.08)";
  g.fillRect(M.x + 1, M.y + ch, M.w - 2, 1);
  ["#ff5f57", "#febc2e", "#28c840"].forEach((c, i) => {
    g.beginPath();
    g.arc(M.x + u(15) + i * u(11.5), M.y + ch / 2, u(3.6), 0, Math.PI * 2);
    g.fillStyle = c;
    g.globalAlpha = 0.8;
    g.fill();
    g.globalAlpha = 1;
  });
  g.textBaseline = "middle";
  g.font = `600 ${px(10.5, 9)} ${mono}`;
  g.fillStyle = col.soft;
  g.fillText(`your machine · ${MODEL.cores} cores`, M.x + u(56), M.y + ch / 2 + 0.5);
  // Every agent's place, lit or not.
  for (const t of G.tiles) {
    rr(g, t, u(5));
    g.strokeStyle = "rgba(196,212,255,0.07)";
    g.stroke();
  }
  // The meter.
  g.font = `600 ${px(G.tall ? 9 : 10, 8.5)} ${mono}`;
  g.fillStyle = col.muted;
  g.textBaseline = "alphabetic";
  g.fillText(G.tall ? "CPU" : "LOCAL CPU", G.bars[0]!.x, G.bars[0]!.y - u(G.tall ? 5 : 7));
  g.textAlign = "right";
  g.fillStyle = col.faint;
  g.fillText(`${MODEL.cores} cores`, G.bars.at(-1)!.x + G.bars.at(-1)!.w, G.bars[0]!.y - u(G.tall ? 5 : 7));
  g.textAlign = "left";
  for (const b of G.bars) {
    rr(g, b, u(2.5));
    g.fillStyle = "rgba(196,212,255,0.07)";
    g.fill();
  }

  /* The hub. */
  g.save();
  g.beginPath();
  g.arc(hub[0], hub[1], hubR, 0, Math.PI * 2);
  const hg = g.createRadialGradient(hub[0], hub[1] - hubR * 0.35, 1, hub[0], hub[1], hubR + 1);
  hg.addColorStop(0, "#1d2846");
  hg.addColorStop(1, "#0a0f1c");
  g.fillStyle = hg;
  if (remote) {
    g.shadowColor = "rgba(255,181,71,0.7)";
    g.shadowBlur = shadow(26);
  }
  g.fill();
  g.restore();
  g.beginPath();
  g.arc(hub[0], hub[1], hubR, 0, Math.PI * 2);
  g.lineWidth = Math.max(1.3, u(1.7));
  g.strokeStyle = remote ? col.amber : "rgba(150,160,184,0.4)";
  g.stroke();
  g.lineWidth = Math.max(1.4, u(1.9));
  g.lineCap = "round";
  g.lineJoin = "round";
  const k = hubR / 17;
  g.beginPath();
  g.moveTo(hub[0] - 6 * k, hub[1] - 4.5 * k);
  g.lineTo(hub[0] - 1.5 * k, hub[1]);
  g.lineTo(hub[0] - 6 * k, hub[1] + 4.5 * k);
  g.moveTo(hub[0] + 1 * k, hub[1] + 5 * k);
  g.lineTo(hub[0] + 6.5 * k, hub[1] + 5 * k);
  g.stroke();
  g.lineCap = "butt";
  g.font = `700 ${px(11, 9.5)} ${sans}`;
  g.fillStyle = remote ? "#fff" : col.faint;
  if (G.tall) {
    g.textAlign = "center";
    g.textBaseline = "bottom";
    g.fillText(remote ? "rch" : "off", hub[0], hub[1] - hubR - u(4));
  } else {
    g.textAlign = "center";
    g.textBaseline = "top";
    g.fillText(remote ? "rch" : "off", hub[0], hub[1] + hubR + u(7));
  }
  g.textAlign = "left";

  /* The rack. */
  G.blades.forEach((b, i) => {
    const r = b.r;
    const grad = g.createLinearGradient(r.x, 0, r.x + r.w, 0);
    grad.addColorStop(0, "rgba(15,22,39,0.97)");
    grad.addColorStop(1, "rgba(9,13,23,0.97)");
    rr(g, r, u(G.tall ? 7 : 10));
    g.fillStyle = grad;
    g.fill();
    rr(g, { x: r.x + 0.5, y: r.y + 0.5, w: r.w - 1, h: r.h - 1 }, u(G.tall ? 7 : 10));
    g.strokeStyle = remote ? "rgba(92,200,255,0.24)" : "rgba(196,212,255,0.1)";
    g.lineWidth = 1;
    g.stroke();
    g.font = `600 ${px(G.tall ? 9 : 9.5, 8.5)} ${mono}`;
    g.textBaseline = "middle";
    g.fillStyle = remote ? col.soft : "rgba(150,160,184,0.55)";
    g.fillText(G.tall ? `w${i + 1}` : `worker ${i + 1}`, b.led[0] + u(G.tall ? 7 : 9), b.led[1] + 0.5);
    if (!G.tall) {
      g.textAlign = "right";
      g.fillStyle = remote ? col.faint : "rgba(125,136,159,0.5)";
      g.fillText(`${MODEL.slots * MODEL.perBuild} cores`, r.x + r.w - u(10), b.led[1] + 0.5);
      g.textAlign = "left";
    }
    for (const bay of b.bays) {
      rr(g, bay, u(3));
      g.fillStyle = "rgba(196,212,255,0.05)";
      g.fill();
    }
    g.fillStyle = remote ? "rgba(196,212,255,0.08)" : "rgba(196,212,255,0.045)";
    for (const c of b.cells) g.fillRect(c.x, c.y, c.w, c.h);
  });
  if (!G.tall) {
    g.font = `600 ${px(9.5, 8.5)} ${mono}`;
    g.fillStyle = remote ? col.muted : col.faint;
    g.textBaseline = "alphabetic";
    g.fillText(`YOUR FLEET · ${MODEL.workers} WORKERS`, rack.x, rack.y - u(10));
  }
}

/* ---------- The frame layer ---------- */

const PHASES = ["off", "edit", "build", "wait", "up", "remote", "down"] as const;

/** What the frame layer remembers between frames: each agent's last phase, and when its outputs last came home. */
export class Trail {
  prev = new Int8Array(MODEL.agents).fill(-1);
  landed = new Float64Array(MODEL.agents).fill(-9);
  pulse = 0;
  paths = new Map<number, Path>();
  reset() {
    this.prev.fill(-1);
    this.landed.fill(-9);
    this.pulse = 0;
  }
}

const tmp: Pt = [0, 0];

export function paintFrame(
  g: CanvasRenderingContext2D,
  G: Geometry,
  sp: Sprites,
  world: World,
  remote: boolean,
  clock: { now: number; sim: number; dt: number },
  tr: Trail,
  col: Palette,
) {
  const { s, machine: M, clip } = G;
  const u = (v: number) => v * s;
  g.clearRect(clip.x, clip.y, clip.w, clip.h);
  const cpu = world.cpu;
  const hot = cpu > 1.05;

  /* Heat: the machine glows and tints as demand passes its cores. */
  const heat = clamp((cpu - 0.9) / 1.4, 0, 1);
  if (heat > 0.01) {
    g.globalAlpha = heat * (0.86 + 0.14 * Math.sin(clock.now * 2.6));
    g.drawImage(sp.heat, M.x - sp.heatPad, M.y - sp.heatPad, M.w + 2 * sp.heatPad, M.h + 2 * sp.heatPad);
    g.globalAlpha = 1;
    g.fillStyle = `rgba(255,70,40,${(0.09 * heat).toFixed(3)})`;
    rr(g, M, u(16));
    g.fill();
  }

  /* Agents. */
  for (const a of world.agents) {
    const p = PHASES.indexOf(a.phase);
    const was = tr.prev[a.id]!;
    if (was === 6 && p === 1) tr.landed[a.id] = clock.now;
    tr.prev[a.id] = p;
    if (a.phase === "off") continue;
    const t = G.tiles[a.id]!;
    const since = clock.now - tr.landed[a.id]!;
    let fill = "rgba(196,212,255,0.03)";
    let edge = "rgba(196,212,255,0.17)";
    let bar = "";
    let progress = 0;
    if (a.phase === "build") {
      fill = hot ? "rgba(255,92,60,0.2)" : "rgba(255,138,61,0.14)";
      edge = hot ? col.hot : col.heat;
      bar = edge;
      progress = 1 - Math.max(0, a.work) / a.total;
    } else if (a.phase === "wait") {
      fill = "rgba(255,181,71,0.06)";
      edge = "rgba(255,181,71,0.7)";
    } else if (a.phase === "up") {
      fill = "rgba(255,181,71,0.12)";
      edge = col.amber;
      bar = col.amber;
      progress = 1 - a.t / MODEL.up;
    } else if (a.phase === "remote") {
      fill = "rgba(92,200,255,0.07)";
      edge = "rgba(92,200,255,0.62)";
      bar = col.cool;
      progress = 1 - Math.max(0, a.work) / a.total;
    } else if (a.phase === "down") {
      fill = "rgba(92,200,255,0.13)";
      edge = "#a3e2ff";
      bar = "#a3e2ff";
      progress = 1;
    } else if (since < 1) {
      // Outputs just landed.
      fill = `rgba(74,222,128,${(0.16 * (1 - since)).toFixed(3)})`;
      edge = `rgba(74,222,128,${(0.25 + 0.7 * (1 - since)).toFixed(3)})`;
    }
    rr(g, t, u(5));
    g.fillStyle = fill;
    g.fill();
    g.strokeStyle = edge;
    g.lineWidth = 1;
    g.stroke();
    // A prompt and output lines; remote output keeps arriving.
    const lx = t.x + u(5);
    const lh = Math.max(1.4, u(2));
    g.fillStyle = "rgba(196,212,255,0.32)";
    g.fillRect(lx, t.y + u(5), u(4), lh);
    g.fillStyle = "rgba(196,212,255,0.15)";
    if (a.phase === "remote") {
      const tick = Math.floor(clock.sim * 3 + a.id);
      const w1 = 0.25 + ((tick * 37 + a.id * 11) % 50) / 100;
      const w2 = 0.2 + ((tick * 53 + a.id * 7) % 45) / 100;
      g.fillStyle = "rgba(163,226,255,0.4)";
      g.fillRect(lx + u(6), t.y + u(5), (t.w - u(16)) * w1, lh);
      g.fillStyle = "rgba(163,226,255,0.22)";
      g.fillRect(lx, t.y + u(9.5), (t.w - u(10)) * w2, lh);
    } else {
      g.fillRect(lx + u(6), t.y + u(5), Math.min(t.w * 0.42, u(18)), lh);
      g.fillRect(lx, t.y + u(9.5), Math.min(t.w * 0.32, u(14)), lh);
      if (a.phase === "edit" && since >= 1 && (clock.now * 1.4 + a.id * 0.37) % 1 < 0.5) {
        g.fillStyle = "rgba(255,181,71,0.7)";
        g.fillRect(lx + Math.min(t.w * 0.32, u(14)) + u(2), t.y + u(8.5), u(3), u(4));
      }
    }
    const by = t.y + t.h - u(5.5);
    const bw = t.w - u(10);
    if (bar) {
      g.fillStyle = "rgba(196,212,255,0.08)";
      g.fillRect(lx, by, bw, u(2.5));
      g.fillStyle = bar;
      g.fillRect(lx, by, bw * clamp(progress, 0, 1), u(2.5));
    } else if (a.phase === "wait") {
      g.fillStyle = col.amber;
      const lit = Math.floor(clock.now * 3) % 3;
      for (let i = 0; i < 3; i++) {
        g.globalAlpha = i === lit ? 1 : 0.35;
        g.fillRect(lx + i * u(4.5), by, u(2.5), u(2.5));
      }
      g.globalAlpha = 1;
    } else if (since < 1) {
      // A tick.
      g.strokeStyle = `rgba(74,222,128,${(1 - since).toFixed(3)})`;
      g.lineWidth = Math.max(1.2, u(1.4));
      g.beginPath();
      g.moveTo(t.x + t.w - u(13), t.y + t.h / 2);
      g.lineTo(t.x + t.w - u(10), t.y + t.h / 2 + u(3));
      g.lineTo(t.x + t.w - u(5), t.y + t.h / 2 - u(3));
      g.stroke();
      g.lineWidth = 1;
    }
  }

  /* The core meter. */
  const fillCol = hot ? col.hot : cpu > 0.6 ? col.heat : col.amber;
  for (let i = 0; i < G.bars.length; i++) {
    const f = clamp(cpu * MODEL.cores - i, 0, 1);
    if (f <= 0) break;
    const b = G.bars[i]!;
    const h = b.h * f;
    g.fillStyle = fillCol;
    g.fillRect(b.x, b.y + b.h - h, b.w, h);
    g.fillStyle = "rgba(255,240,220,0.55)";
    g.fillRect(b.x, b.y + b.h - h, b.w, Math.min(h, u(1.5)));
  }

  /* The rack. */
  for (let w = 0; w < G.blades.length; w++) {
    const b = G.blades[w]!;
    const held = world.slots[w]!;
    let busy = 0;
    for (let k = 0; k < held.length; k++) {
      const id = held[k];
      if (id === null || id === undefined) continue;
      busy++;
      const a = world.agents[id]!;
      const bay = b.bays[k]!;
      let f = 0;
      let c = col.cool;
      if (a.phase === "up") {
        f = 1 - a.t / MODEL.up;
        c = "rgba(255,181,71,0.85)";
      } else if (a.phase === "remote") f = 1 - Math.max(0, a.work) / a.total;
      else if (a.phase === "down") {
        f = a.t / MODEL.down;
        c = "#a3e2ff";
      }
      g.fillStyle = c;
      g.fillRect(bay.x, bay.y, Math.max(u(2), bay.w * clamp(f, 0, 1)), bay.h);
      if (a.phase === "remote") g.drawImage(sp.cells, b.cells[k * 8]!.x, b.cells[k * 8]!.y, sp.cellSpan, b.cells[0]!.h);
    }
    const [lx, ly] = b.led;
    const lr = u(G.tall ? 2.6 : 3.1);
    if (remote && busy) {
      g.drawImage(sp.green, lx - u(7), ly - u(7), u(14), u(14));
      rr(g, b.r, u(G.tall ? 7 : 10));
      g.strokeStyle = "rgba(92,200,255,0.42)";
      g.stroke();
    }
    g.beginPath();
    g.arc(lx, ly, lr, 0, Math.PI * 2);
    g.fillStyle = !remote ? "rgba(150,160,184,0.3)" : busy ? col.ok : "rgba(74,222,128,0.35)";
    g.fill();
  }

  if (!remote) return;

  /* Builds in flight: source going out in amber, output streaming back and outputs coming home in cool. */
  let pulse = tr.pulse * Math.exp(-clock.dt * 5);
  for (const a of world.agents) {
    if (!a.slot || a.phase === "wait") continue;
    const key = a.id * 64 + a.slot[0];
    let path = tr.paths.get(key);
    if (!path) tr.paths.set(key, (path = route(G, a.id, a.slot[0])));
    if (a.phase === "up" || a.phase === "down") {
      const out = a.phase === "up";
      const v = out ? 1 - a.t / MODEL.up : a.t / MODEL.down;
      const img = out ? sp.amber : sp.cool;
      for (let k = 4; k >= 1; k--) {
        at(path, v + (out ? -1 : 1) * k * 0.022, tmp);
        const r = u(9) * (1 - k * 0.14);
        g.globalAlpha = 0.55 - k * 0.11;
        g.drawImage(img, tmp[0] - r, tmp[1] - r, 2 * r, 2 * r);
      }
      g.globalAlpha = 1;
      at(path, v, tmp);
      const r = u(out ? 9 : 10.5);
      g.drawImage(img, tmp[0] - r, tmp[1] - r, 2 * r, 2 * r);
      if (Math.abs(v - path.hubAt) < 0.05) pulse = 1;
    } else if (a.phase === "remote") {
      // Output, a little at a time for as long as the build runs, from the worker to the machine's port.
      const ran = (a.total - Math.max(0, a.work)) / MODEL.perBuild;
      const span = 1 - path.portAt;
      const r = u(4.4);
      for (let k = 0; k < 4; k++) {
        const v = (clock.sim * 0.4 + k / 4 + a.id * 0.137) % 1;
        if (v > ran * 0.4) continue;
        at(path, 1 - v * span, tmp);
        // Each mote fades in at the worker and out as it reaches the machine.
        g.globalAlpha = Math.min(1, v * 8, (1 - v) * 6) * 0.9;
        g.drawImage(sp.spark, tmp[0] - r, tmp[1] - r, 2 * r, 2 * r);
      }
      g.globalAlpha = 1;
    }
  }
  tr.pulse = pulse;
  if (pulse > 0.02) {
    const [hx, hy] = G.hub;
    g.globalAlpha = pulse;
    g.drawImage(sp.ring, hx - 2 * G.hubR, hy - 2 * G.hubR, 4 * G.hubR, 4 * G.hubR);
    g.globalAlpha = 1;
  }
}
