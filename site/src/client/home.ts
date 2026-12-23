/** The home page's behaviour: figures that load as they come near, entrances, and the chapter marker. */

const figures: Record<string, () => Promise<{ default: (root: HTMLElement) => void | Promise<void> }>> = {
  storm: () => import("../figures/storm"),
  "storm-run": () => import("../figures/storm-run"),
  classifier: () => import("../figures/classifier"),
  exchange: () => import("../figures/exchange"),
  selection: () => import("../figures/selection"),
  "disk-budget": async () => ({ default: (await import("../figures/selection")).mountBudget }),
  trip: () => import("../figures/trip"),
  transfer: () => import("../figures/transfer"),
  failopen: () => import("../figures/failopen"),
  catalog: () => import("../figures/catalog"),
  agents: () => import("../figures/tabs"),
  rabs: () => import("../figures/rabs"),
  "rabs-why": () => import("../figures/rabs-why"),
  "rabs-plan": () => import("../figures/rabs-plan"),
};

/** The engine package each figure runs (facts.engine, as build.ts writes it). */
const engines: Record<string, string> = { classifier: "classifier", "storm-run": "storm", exchange: "hook", catalog: "catalog", "rabs-why": "rabs", "rabs-plan": "rabs" };
let engine: { wasm: string; packages: Record<string, { wasm: string }> } | undefined;
const fetched = new Set<string>();
/** Starts fetching a figure's wasm alongside its script, not after it; the figure's own fetch takes this response. */
function prefetch(fig: string) {
  const name = engines[fig];
  if (!name) return;
  engine ??= JSON.parse(document.getElementById("facts")!.textContent!).engine;
  const href = name === "classifier" ? engine!.wasm : engine!.packages[name]!.wasm;
  if (fetched.has(href)) return;
  fetched.add(href);
  document.head.append(Object.assign(document.createElement("link"), { rel: "preload", as: "fetch", crossOrigin: "anonymous", href }));
}

async function mount(el: HTMLElement) {
  const load = figures[el.dataset.fig!];
  if (!load) return;
  try {
    prefetch(el.dataset.fig!);
    await (await load()).default(el);
    el.dataset.ready = "";
  } catch (error) {
    console.error(`Figure ${el.dataset.fig} did not start`, error);
    const note = document.createElement("p");
    note.className = "fig-fail";
    note.textContent = "This figure didn’t load. Reloading the page usually brings it back.";
    // The hero says so in its console, in place of the controls. The console keeps its height, so the copy above it and
    // the page below don't move; the poster stays in the scene. The note under the console, which describes the live
    // model, keeps its room but goes blank.
    const controls = el.querySelector<HTMLElement>(".console");
    if (controls) {
      controls.style.minHeight = `${controls.offsetHeight}px`;
      controls.replaceChildren(note);
      const about = el.querySelector<HTMLElement>(".console-note");
      if (about) about.style.visibility = "hidden";
    } else el.append(note);
  }
}

const near = new IntersectionObserver(
  (entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      near.unobserve(e.target);
      void mount(e.target as HTMLElement);
    }
  },
  { rootMargin: "800px 0px" },
);

const shown = new IntersectionObserver(
  (entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      shown.unobserve(e.target);
      e.target.classList.add("seen");
    }
  },
  { rootMargin: "0px 0px -6% 0px", threshold: 0.02 },
);

// The browser checks every watched element on each frame it draws, and the hero draws all the time, so the page watches
// few: each block below the hero stands in for its figures and entrances until it comes within 3200px of the screen,
// four times the figures' 800px. Each is then watched before it can trigger and triggers where it always has, even in
// a smooth scroll across the whole page (up to ~2,300px a frame); after an instant jump, one frame later.
const ahead = new IntersectionObserver(
  (entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      ahead.unobserve(e.target);
      for (const el of e.target.querySelectorAll<HTMLElement>("[data-fig]")) near.observe(el);
      for (const el of e.target.querySelectorAll(".reveal")) shown.observe(el);
    }
  },
  { rootMargin: "3200px 0px" },
);
const blocks = [...document.querySelectorAll("main > :not([data-fig])")].filter((b) => b.querySelector("[data-fig], .reveal"));
for (const b of blocks) ahead.observe(b);
// The hero, and anything else outside those blocks, is watched from the start.
const outside = (el: Element) => !blocks.some((b) => b.contains(el));
for (const el of document.querySelectorAll<HTMLElement>("[data-fig]")) if (outside(el)) near.observe(el);
for (const el of document.querySelectorAll(".reveal")) if (outside(el)) shown.observe(el);
// The entrances are animations that home.css gives only while motion is welcome, so turning reduced motion off (or on
// and off again) would start every one already shown over again. Each that has had its turn is marked first: a seen
// reveal and a RABS row that has flashed get .done; a storm timeline already on screen loses data-play.
matchMedia("(prefers-reduced-motion: reduce)").addEventListener("change", (q) => {
  if (q.matches) return;
  for (const el of document.querySelectorAll(".reveal.seen, .rw-table tr.lit")) el.classList.add("done");
  for (const el of document.querySelectorAll(".fig.seen .ss-tl[data-play]")) el.removeAttribute("data-play");
});

// Marks the chapter being read in the header: the one that spans 42% of the window's height. Where each chapter starts and
// ends in the page is read only when the layout changes (a ResizeObserver on the page and on each of its blocks reports
// that after a layout that happens anyway), so a scroll frame only compares those places with scrollY instead of
// measuring nine boxes. scrollY is read in an animation frame, as the header's is (static/site.js), so the two reads
// share one style update: on this page, reading it in the scroll event made the browser restyle twice a frame, once
// for that read and again for the header's (measured, perf pass 9). The docs pages' section marker reads in the scroll
// event, where nothing has changed styles by then.
const spies = [...document.querySelectorAll<HTMLElement>("[data-spy]")];
const chapters = [...document.querySelectorAll<HTMLElement>("[data-chapter]")];
let current = "";
let spans: [number, number][] = [];
let line = 0;
let queued = 0;
const spy = () => {
  queued = 0;
  const y = scrollY;
  const i = spans.findIndex(([top, bottom]) => top - y <= line && bottom - y > line);
  const id = chapters[i]?.dataset.chapter ?? "";
  if (id === current) return;
  current = id;
  for (const a of spies) {
    if (a.dataset.spy === id) a.setAttribute("aria-current", "true");
    else a.removeAttribute("aria-current");
  }
};
const place = () => {
  const y = scrollY;
  spans = chapters.map((c) => {
    const box = c.getBoundingClientRect();
    return [box.top + y, box.bottom + y];
  });
  line = innerHeight * 0.42;
  spy();
};
const moved = new ResizeObserver(place);
moved.observe(document.body);
for (const b of document.querySelectorAll("main > *")) moved.observe(b);
// A phone's toolbar can change the window's height without changing the page.
addEventListener("resize", place, { passive: true });
addEventListener("scroll", () => (queued ||= requestAnimationFrame(spy)), { passive: true });
place();

// Parts of chapters far from the screen skip style, layout and paint (content-visibility: auto). A skipped part stands
// in at its last rendered height, or before its first render at the height measured here, so the page keeps exactly
// its full height and every link lands where it always has. Heights are measured once the fonts have loaded, and again
// when the page's width or its fonts change, as both move text between lines. A ResizeObserver reports them after a
// layout that happens anyway, so measuring forces nothing.
const main = document.querySelector("main")!;
// home.css contains the parts only where their shadows can paint outside them; elsewhere they stay as they are.
const parts = CSS.supports("overflow-clip-margin", "6rem") ? [...document.querySelectorAll<HTMLElement>(".chapter > *")] : [];
const frame = () => new Promise((done) => requestAnimationFrame(done));
let round = 0;
let skipping = false;
async function measure() {
  const mine = ++round;
  if (skipping) {
    // Render every part again and let a frame pass, so no part keeps a height remembered at the old width.
    skipping = false;
    for (const p of parts) p.style.contentVisibility = p.style.containIntrinsicBlockSize = "";
    await frame();
    await frame();
    if (mine !== round) return;
  }
  const heights = new Map<Element, number>();
  let waiting = -1;
  const watch = new ResizeObserver((entries) => {
    if (mine !== round) return watch.disconnect();
    // The content box: a placeholder size stands for the contents, and the part's padding comes on top of it.
    for (const e of entries) heights.set(e.target, e.contentBoxSize[0]!.blockSize);
    if (heights.size < parts.length || waiting >= 0) return;
    // A part skipped while an animation inside it is still playing (the RABS table's flash plays once as the page
    // loads, far below the screen) leaves that animation waiting for a restyle that skipped content never gets, and the
    // browser then renders a frame every vsync, with nothing on screen changing, until the reader scrolls. So a part
    // with an animation playing inside is skipped once that has ended (most have none), and the observer keeps its
    // height current meanwhile.
    const playing = document.getAnimations().filter((a) => Number.isFinite(a.effect?.getComputedTiming().endTime));
    waiting = 0;
    for (const p of parts) {
      const inside = playing.filter((a) => {
        const target = (a.effect as KeyframeEffect | null)?.target;
        return target && p.contains(target);
      });
      if (!inside.length) skip(p);
      else {
        waiting++;
        void Promise.all(inside.map((a) => a.finished.catch(() => {}))).then(() => {
          skip(p);
          if (!--waiting) watch.disconnect();
        });
      }
    }
    skipping = true;
    if (!waiting) watch.disconnect();
  });
  const skip = (p: HTMLElement) => {
    if (mine !== round) return;
    p.style.containIntrinsicBlockSize = `auto ${heights.get(p)}px`;
    p.style.contentVisibility = "auto";
  };
  for (const p of parts) watch.observe(p);
}
if (parts.length)
  void (async () => {
    // The first frame's layout asks for every font the page uses; wait for those.
    await new Promise((done) => requestAnimationFrame(() => setTimeout(done)));
    while (document.fonts.status === "loading") await document.fonts.ready;
    await measure();
    document.fonts.addEventListener("loadingdone", () => void measure());
    let width = 0;
    new ResizeObserver(([e]) => {
      const now = e!.contentBoxSize[0]!.inlineSize;
      if (width && now !== width) void measure();
      width = now;
    }).observe(main);
  })();
