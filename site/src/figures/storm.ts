/**
 * The hero: agents on one machine, a fleet beside it, and where their builds run.
 *
 * A queueing model. Two copies of the same world run side by side from the same random seeds, one with every build on
 * the local cores and one with builds sent to the fleet, so the console can show both at once. scene.ts draws it; the
 * pins over the scene carry its numbers, and the hook's rewrites, which the real classifier made when the page was built.
 */
import { isTall, layout, paintBase, paintFrame, PIN_NAMES, sprites, Trail, type Geometry, type Palette, type PinName, type Rect, type Sprites } from "./scene";

export const MODEL = {
  cores: 16,
  /** Cores one build wants. */
  perBuild: 8,
  workers: 6,
  /**
   * Builds at once per worker, so slots × perBuild cores each. Eighteen in all, fewer than the slider's 24 agents: at
   * the top of the range builds queue for a slot, as they do on a real fleet that is too small.
   */
  slots: 3,
  /** Seconds to sync the source up, and to bring outputs back. */
  up: 1.5,
  down: 1.5,
  /** Local cores the transfer itself uses while it runs, and while a remote build streams output. */
  transferCost: 0.5,
  streamCost: 0.05,
  edit: [6, 16] as const,
  /** Seconds of work at full width. */
  work: [14, 26] as const,
  agents: 24,
};

type Phase = "off" | "edit" | "build" | "wait" | "up" | "remote" | "down";
interface Agent {
  id: number;
  phase: Phase;
  /** Seconds left in a timed phase. */
  t: number;
  /** Core-seconds of work left. */
  work: number;
  total: number;
  slot?: [number, number];
  rand: () => number;
}

function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const between = (r: () => number, [a, b]: readonly [number, number]) => a + (b - a) * r();

export class World {
  agents: Agent[];
  slots: (number | null)[][];
  queue: number[] = [];
  /** Smoothed share of local cores in demand, 1 = all of them. */
  cpu = 0;
  done = 0;
  constructor(
    readonly remote: boolean,
    public active: number,
    seed = 7,
  ) {
    this.agents = Array.from({ length: MODEL.agents }, (_, id) => {
      const rand = rng(seed * 1000 + id);
      return { id, phase: "off" as Phase, t: 0, work: 0, total: 1, rand };
    });
    this.slots = Array.from({ length: MODEL.workers }, () => Array<number | null>(MODEL.slots).fill(null));
    this.setActive(active);
  }

  setActive(n: number) {
    this.active = n;
    for (const a of this.agents) {
      if (a.id < n && a.phase === "off") {
        a.phase = "edit";
        a.t = between(a.rand, MODEL.edit) * a.rand();
      } else if (a.id >= n && a.phase !== "off") this.release(a, "off");
    }
    // Agents switched off may have held slots: the builds waiting take them, first come first served.
    this.drain();
  }

  /** Starts queued builds on free slots in the order they arrived, until the queue or the slots run out. */
  private drain() {
    while (this.queue.length) {
      const next = this.agents[this.queue[0]!]!;
      if (!this.assign(next)) break;
      this.queue.shift();
    }
  }

  private release(a: Agent, next: Phase) {
    if (a.slot) {
      this.slots[a.slot[0]]![a.slot[1]] = null;
      a.slot = undefined;
    }
    this.queue = this.queue.filter((id) => id !== a.id);
    a.phase = next;
    if (next === "edit") a.t = between(a.rand, MODEL.edit);
  }

  private assign(a: Agent) {
    let best = -1;
    let free = 0;
    this.slots.forEach((w, i) => {
      const f = w.filter((s) => s === null).length;
      if (f > free) [best, free] = [i, f];
    });
    if (best < 0) return false;
    const s = this.slots[best]!.indexOf(null);
    this.slots[best]![s] = a.id;
    a.slot = [best, s];
    a.phase = "up";
    a.t = MODEL.up;
    return true;
  }

  /** The cores each phase asks of the local machine. */
  demand() {
    let d = 0;
    for (const a of this.agents) {
      if (a.phase === "build") d += MODEL.perBuild;
      else if (a.phase === "up" || a.phase === "down") d += MODEL.transferCost;
      else if (a.phase === "remote") d += MODEL.streamCost;
    }
    return d;
  }

  step(dt: number) {
    let building = 0;
    for (const a of this.agents) if (a.phase === "build") building++;
    const share = building ? Math.min(MODEL.perBuild, MODEL.cores / building) : 0;
    for (const a of this.agents) {
      switch (a.phase) {
        case "edit":
          a.t -= dt;
          if (a.t <= 0) {
            a.total = a.work = MODEL.perBuild * between(a.rand, MODEL.work);
            if (!this.remote) a.phase = "build";
            else if (!this.assign(a)) {
              a.phase = "wait";
              this.queue.push(a.id);
            }
          }
          break;
        case "build":
          a.work -= share * dt;
          if (a.work <= 0) {
            this.done++;
            this.release(a, "edit");
          }
          break;
        case "up":
          a.t -= dt;
          if (a.t <= 0) a.phase = "remote";
          break;
        case "remote":
          a.work -= MODEL.perBuild * dt;
          if (a.work <= 0) {
            a.phase = "down";
            a.t = MODEL.down;
          }
          break;
        case "down":
          a.t -= dt;
          if (a.t <= 0) {
            this.done++;
            this.release(a, "edit");
            this.drain();
          }
          break;
      }
    }
    const target = this.demand() / MODEL.cores;
    this.cpu += (target - this.cpu) * Math.min(1, dt / 1.5);
  }

  run(seconds: number, dt = 0.1) {
    for (let t = 0; t < seconds; t += dt) this.step(dt);
  }

  counts() {
    let here = 0;
    let fleet = 0;
    let waiting = 0;
    for (const a of this.agents) {
      if (a.phase === "build") here++;
      else if (a.phase === "up" || a.phase === "remote" || a.phase === "down") fleet++;
      else if (a.phase === "wait") waiting++;
    }
    return { here, fleet, waiting };
  }

  /** Builds held by one worker's slots. */
  held(worker: number) {
    let n = 0;
    for (const s of this.slots[worker]!) if (s !== null) n++;
    return n;
  }
}

/** The two worlds as the page opens: the same seeds and the same warm-up on the server and in the browser. */
export function opening(agents: number) {
  const on = new World(true, agents);
  const off = new World(false, agents);
  on.run(90);
  off.run(90);
  return { on, off };
}

const plural = (k: number, one: string) => `${k} ${one}${k === 1 ? "" : "s"}`;

/** What the scene shows, in words. */
export function describe(w: World, remote: boolean) {
  const c = w.counts();
  return `Your machine with ${plural(w.active, "agent")}, the rch hook and a rack of ${MODEL.workers} workers. ${remote ? "With RCH" : "Without RCH"}: local CPU demand ${Math.round(w.cpu * 100)} percent, ${plural(c.here, "build")} on this machine, ${c.fleet} on the fleet, ${c.waiting} waiting.`;
}

/* ---------- The figure ---------- */

/** Model seconds per real second: quick enough to see builds come and go, slow enough to follow one. */
const SIM = 2.5;
/** Seconds each of the hook pin's commands stays up. */
const CYCLE = 4.5;

export default function mount(root: HTMLElement) {
  const scene = root.querySelector<HTMLElement>(".hero-scene")!;
  const baseCv = scene.querySelector<HTMLCanvasElement>("canvas.base")!;
  const liveCv = scene.querySelector<HTMLCanvasElement>("canvas.live")!;
  const base = baseCv.getContext("2d")!;
  const live = liveCv.getContext("2d")!;
  const css = getComputedStyle(document.documentElement);
  const C = (v: string) => css.getPropertyValue(v).trim();
  const col: Palette = {
    line: C("--line-2"),
    faint: C("--faint"),
    muted: C("--muted"),
    soft: C("--soft"),
    heat: C("--heat"),
    hot: C("--hot"),
    amber: C("--amber"),
    cool: C("--cool"),
    ok: C("--ok"),
  };

  const slider = root.querySelector<HTMLInputElement>("[data-range=agents] input");
  let remote = root.dataset.mode !== "off";
  const worlds = opening(Number(slider?.value ?? 10));
  const world = () => (remote ? worlds.on : worlds.off);

  /* ---------- Layout: on a resize only ---------- */
  let G: Geometry | undefined;
  let sp: Sprites | undefined;
  const trail = new Trail();
  const clock = { now: 0, sim: 0, dt: 0 };
  const pins = new Map<PinName, HTMLElement>();
  for (const el of scene.querySelectorAll<HTMLElement>("[data-pin]")) pins.set(el.dataset.pin as PinName, el);

  /** The part of the scene the copy, the console and the header leave open, in the scene's own coordinates. */
  const open = (box: DOMRect): Rect => {
    const [W, H] = [box.width, box.height];
    let [x0, y0, y1] = [0, 0, H];
    const gap = 28;
    for (const el of root.querySelectorAll<HTMLElement>("[data-avoid]")) {
      let [l, t, r, b] = [Infinity, Infinity, -Infinity, -Infinity];
      for (const c of el.dataset.avoid === "box" ? [el] : Array.from(el.children)) {
        const q = c.getBoundingClientRect();
        if (!q.width || !q.height) continue;
        [l, t, r, b] = [Math.min(l, q.left), Math.min(t, q.top), Math.max(r, q.right), Math.max(b, q.bottom)];
      }
      if (!(r > l)) continue;
      const [ql, qt, qr, qb] = [l - box.left, t - box.top, r - box.left, b - box.top];
      if (qr <= 0 || ql >= W || qb <= 0 || qt >= H) continue;
      // The console runs along the bottom, the copy down the left; a block that only clips the top pushes it down.
      if (qt > H * 0.55) y1 = Math.min(y1, qt - gap);
      else if (Math.min(qb, H) - Math.max(qt, 0) > H * 0.3) x0 = Math.max(x0, qr + gap * 1.5);
      else y0 = Math.max(y0, qb + gap * 0.5);
    }
    const header = document.querySelector("header.top")?.getBoundingClientRect().bottom ?? 0;
    const top = box.top + scrollY;
    if (top < header) y0 = Math.max(y0, header - top + 10);
    // Keep clear of the edges by about the page's own gutter.
    const inset = Math.max(20, Math.min(48, W * 0.03));
    x0 = Math.max(x0, inset);
    const x1 = W - inset;
    return { x: x0, y: y0, w: Math.max(1, x1 - x0), h: Math.max(1, y1 - y0) };
  };

  /**
   * Hangs each pin from its point and leaves out any that would cover a more important one, the copy or the edge. Runs
   * on a resize only, so it measures each pin as it is then. The hook pin's size holds: it is as wide as its widest
   * command. A value pin's text changes between resizes (the CPU pin's percentage; "idle" or "2 of 3" on the worker
   * pin) by a character or two; each hangs from its point by its right end, so that moves only its left edge, a few
   * pixels.
   */
  const placePins = () => {
    const g = G!;
    const taken: Rect[] = [];
    const rem = parseFloat(getComputedStyle(document.documentElement).fontSize);
    for (const name of PIN_NAMES) {
      const el = pins.get(name);
      if (!el) continue;
      const pa = parseFloat(getComputedStyle(el).getPropertyValue("--pa")) * rem;
      const p = g.pins[name];
      el.classList.remove("gone");
      if (p.hide) {
        el.classList.add("gone");
        continue;
      }
      el.dataset.place = p.place;
      el.dataset.align = p.align;
      el.style.setProperty("--stem", `${p.stem.toFixed(1)}px`);
      const across = p.align === "end" ? "calc(-100% + var(--pa))" : "-50%";
      const shift = p.place === "above" ? `${across}, calc(-100% - var(--stem))` : p.place === "below" ? `${across}, var(--stem)` : "var(--stem), -50%";
      el.style.transform = `translate3d(${p.x.toFixed(1)}px, ${p.y.toFixed(1)}px, 0) translate(${shift})`;
      const [w, h] = [el.offsetWidth, el.offsetHeight];
      const x = p.place === "right" ? p.x + p.stem : p.align === "end" ? p.x - w + pa : p.x - w / 2;
      const y = p.place === "above" ? p.y - p.stem - h : p.place === "below" ? p.y + p.stem : p.y - h / 2;
      const box = { x, y, w, h };
      const hit = (r: Rect) => box.x < r.x + r.w && r.x < box.x + box.w && box.y < r.y + r.h && r.y < box.y + box.h;
      const out = x < g.free.x - 40 || y < g.free.y - 12 || x + w > g.W - 4 || y + h > g.free.y + g.free.h + 12;
      if (name !== "hook" && (out || taken.some(hit))) el.classList.add("gone");
      else taken.push(box);
    }
  };

  const draw = () => {
    if (G && sp) paintFrame(live, G, sp, world(), remote, clock, trail, col);
  };

  let sizedAs = "";
  const relayout = () => {
    const box = scene.getBoundingClientRect();
    if (box.width < 2 || box.height < 2) return;
    const dpr = Math.min(2, devicePixelRatio || 1);
    const [W, H] = [box.width, box.height];
    const free = isTall(W, H) ? { x: 0, y: 0, w: W, h: H } : open(box);
    // The observers report the same size more than once as the page settles; only a real change is worth a repaint.
    const key = [W, H, dpr, free.x, free.y, free.w, free.h].map((v) => v.toFixed(1)).join();
    if (key === sizedAs) return;
    sizedAs = key;
    G = layout(W, H, free);
    sp = sprites(G, dpr);
    trail.paths.clear();
    baseCv.width = Math.round(W * dpr);
    baseCv.height = Math.round(H * dpr);
    base.setTransform(dpr, 0, 0, dpr, 0, 0);
    const c = G.clip;
    liveCv.style.cssText = `left:${c.x}px;top:${c.y}px;width:${c.w}px;height:${c.h}px`;
    liveCv.width = Math.round(c.w * dpr);
    liveCv.height = Math.round(c.h * dpr);
    live.setTransform(dpr, 0, 0, dpr, -c.x * dpr, -c.y * dpr);
    paintBase(base, G, remote, col);
    placePins();
    draw();
    if (!("live" in root.dataset)) root.dataset.live = "";
  };

  /* ---------- Readouts: text only when it changes, at most four times a second ---------- */
  const q = <T extends HTMLElement>(sel: string) => root.querySelector<T>(sel);
  const out = {
    cpu: q("[data-n=cpu]"),
    other: q("[data-n=other]"),
    here: q("[data-n=here]"),
    fleet: q("[data-n=fleet]"),
    waiting: q("[data-n=waiting]"),
    bar: q("[data-bar=cpu]"),
    pinCpu: q("[data-v=cpu]"),
    pinWorker: q("[data-v=worker]"),
    status: q("[data-status]"),
  };
  const shown = new Map<Element, string>();
  const put = (el: HTMLElement | null, s: string, write = (e: HTMLElement) => (e.textContent = s)) => {
    if (!el || shown.get(el) === s) return;
    shown.set(el, s);
    write(el);
  };
  let lastRead = -1e9;
  let lastSaid = -1e9;
  let said = "";
  const readouts = (force = false) => {
    const now = performance.now();
    if (!force && now - lastRead < 250) return;
    lastRead = now;
    const w = world();
    const other = remote ? worlds.off : worlds.on;
    const c = w.counts();
    const pct = `${Math.round(w.cpu * 100)}%`;
    const hot = String(w.cpu > 1.05);
    // The bar runs to four times the machine's cores; it moves by transform, so it never asks for layout.
    const bar = `scaleX(${Math.min(1, w.cpu / 4).toFixed(3)})`;
    put(out.cpu, pct);
    put(out.other, `${Math.round(other.cpu * 100)}% ${remote ? "without" : "with"} RCH`);
    put(out.here, String(c.here));
    put(out.fleet, String(c.fleet));
    put(out.waiting, String(c.waiting));
    put(out.bar, bar, (e) => (e.style.transform = bar));
    put(out.pinCpu, pct);
    put(out.pinCpu?.parentElement ?? null, hot, (e) => (e.dataset.hot = hot));
    put(out.pinWorker, remote ? `${w.held(MODEL.workers - 1)} of ${MODEL.slots}` : "idle");
    put(out.bar?.parentElement ?? null, hot, (e) => (e.dataset.hot = hot));
    // The drawing's name changes with the numbers, but no more than once a second.
    const key = `${remote}|${w.active}|${Math.round(w.cpu * 10)}|${c.here}|${c.fleet}|${c.waiting}`;
    if (force || (key !== said && now - lastSaid > 1000)) {
      said = key;
      lastSaid = now;
      liveCv.setAttribute("aria-label", describe(w, remote));
    }
  };
  // After a change from the console, say where the model settles.
  let speak = 0;
  const announce = () => {
    clearTimeout(speak);
    speak = window.setTimeout(() => {
      if (out.status) out.status.textContent = describe(world(), remote);
    }, 1500);
  };

  /* ---------- The loop: only while the hero is on screen, the tab is showing and motion is welcome ---------- */
  const motion = matchMedia("(prefers-reduced-motion: reduce)");
  let running = !motion.matches;
  let visible = true;
  // Phones paint every other frame.
  const gapMs = matchMedia("(pointer: coarse)").matches || innerWidth < 700 ? 1000 / 30 : 0;
  let raf = 0;
  let timer = 0;
  let last = 0;
  let cycled = 0;
  let pick = 0;
  const cmds = [...scene.querySelectorAll<HTMLElement>("[data-pin=hook] .cmd")];
  const frame = (now: number) => {
    raf = 0;
    const dt = Math.min(0.1, (now - (last || now)) / 1000);
    last = now;
    clock.dt = dt;
    clock.now += dt;
    clock.sim += dt * SIM;
    worlds.on.step(dt * SIM);
    worlds.off.step(dt * SIM);
    draw();
    readouts();
    if (cmds.length > 1 && clock.now - cycled > CYCLE) {
      cycled = clock.now;
      cmds[pick]!.classList.remove("on");
      pick = (pick + 1) % cmds.length;
      cmds[pick]!.classList.add("on");
    }
    schedule();
  };
  const awake = () => running && visible && !document.hidden;
  function schedule() {
    if (!awake()) {
      last = 0;
      return;
    }
    if (raf || timer) return;
    if (!gapMs) raf = requestAnimationFrame(frame);
    else
      timer = window.setTimeout(() => {
        timer = 0;
        if (awake()) raf = requestAnimationFrame(frame);
        else last = 0;
      }, gapMs - 16);
  }
  const still = () => {
    draw();
    readouts(true);
  };

  /* ---------- The console ---------- */
  for (const b of root.querySelectorAll<HTMLButtonElement>("[data-seg=mode] button"))
    b.addEventListener("click", () => {
      for (const o of root.querySelectorAll("[data-seg=mode] button")) o.setAttribute("aria-pressed", String(o === b));
      const next = b.dataset.v === "on";
      if (next === remote) return;
      remote = next;
      root.dataset.mode = remote ? "on" : "off";
      trail.reset();
      if (G) paintBase(base, G, remote, col);
      still();
      announce();
    });
  const shownN = root.querySelector<HTMLOutputElement>("[data-range=agents] output");
  /** The slider's readout, spoken value and fill, from where the slider actually is. */
  const sync = () => {
    if (!slider) return;
    const n = Number(slider.value);
    if (shownN) shownN.textContent = String(n);
    slider.setAttribute("aria-valuetext", plural(n, "agent"));
    const [lo, hi] = [Number(slider.min), Number(slider.max)];
    slider.style.setProperty("--p", `${((n - lo) / (hi - lo)) * 100}%`);
  };
  slider?.addEventListener("input", () => {
    const n = Number(slider.value);
    worlds.on.setActive(n);
    worlds.off.setActive(n);
    // With the scene still (paused, off screen or a hidden tab), jump ahead to where the model settles.
    if (!awake()) {
      worlds.on.run(40);
      worlds.off.run(40);
    }
    sync();
    still();
    announce();
  });
  const pause = root.querySelector<HTMLButtonElement>("[data-pause]");
  const setPaused = () => pause?.setAttribute("aria-pressed", String(!running));
  pause?.addEventListener("click", () => {
    running = !running;
    setPaused();
    schedule();
  });
  motion.addEventListener("change", () => {
    running = !motion.matches;
    setPaused();
    schedule();
  });
  setPaused();

  /* ---------- Watching the page ---------- */
  new IntersectionObserver((e) => {
    visible = e.some((x) => x.isIntersecting);
    schedule();
  }).observe(scene);
  document.addEventListener("visibilitychange", schedule);
  const ro = new ResizeObserver(relayout);
  ro.observe(scene);
  for (const el of root.querySelectorAll("[data-avoid]")) ro.observe(el);
  // Dragging the window to a screen of another pixel density leaves the box the same size, so the observer misses it.
  const density = () =>
    matchMedia(`(resolution: ${devicePixelRatio}dppx)`).addEventListener(
      "change",
      () => {
        relayout();
        density();
      },
      { once: true },
    );
  density();
  // The labels are drawn in the page's fonts; if they are still on their way, draw the labels again when they land.
  const faces = ['600 10px "JetBrains Mono"', "700 11px Inter"];
  if (!faces.every((f) => document.fonts.check(f)))
    void Promise.all(faces.map((f) => document.fonts.load(f))).then(() => {
      if (G) paintBase(base, G, remote, col);
    });
  relayout();
  readouts(true);
  schedule();
  // The model started from the slider's own position (opening, above), which a browser restoring the page can have
  // moved from the one the page was built with; the readout follows it. Then the console is ready for use.
  sync();
  for (const c of root.querySelectorAll<HTMLButtonElement | HTMLInputElement>(".console button, .console input")) c.disabled = false;
}
