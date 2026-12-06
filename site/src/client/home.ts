/** The home page's behaviour: figures that load as they come near, entrances, and the chapter marker. */

const figures: Record<string, () => Promise<{ default: (root: HTMLElement) => void | Promise<void> }>> = {
  storm: () => import("../figures/storm"),
  "storm-run": () => import("../figures/storm-run"),
  classifier: () => import("../figures/classifier"),
  exchange: () => import("../figures/exchange"),
  selection: () => import("../figures/selection"),
  trip: () => import("../figures/trip"),
  transfer: () => import("../figures/transfer"),
  failopen: () => import("../figures/failopen"),
  catalog: () => import("../figures/catalog"),
  agents: () => import("../figures/tabs"),
  rabs: () => import("../figures/rabs"),
  "rabs-why": () => import("../figures/rabs-why"),
  "rabs-plan": () => import("../figures/rabs-plan"),
};

async function mount(el: HTMLElement) {
  const load = figures[el.dataset.fig!];
  if (!load) return;
  try {
    await (await load()).default(el);
    el.dataset.ready = "";
  } catch (error) {
    console.error(`Figure ${el.dataset.fig} did not start`, error);
    const note = document.createElement("p");
    note.className = "fig-fail";
    note.textContent = "This figure didn’t load. Reloading the page usually brings it back.";
    el.append(note);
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
for (const el of document.querySelectorAll<HTMLElement>("[data-fig]")) near.observe(el);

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
for (const el of document.querySelectorAll(".reveal")) shown.observe(el);

// Marks the chapter being read in the header.
const spies = [...document.querySelectorAll<HTMLElement>("[data-spy]")];
const chapters = [...document.querySelectorAll<HTMLElement>("[data-chapter]")];
let current = "";
let queued = 0;
const spy = () => {
  queued = 0;
  const line = innerHeight * 0.42;
  const hit = chapters.find((c) => {
    const box = c.getBoundingClientRect();
    return box.top <= line && box.bottom > line;
  });
  const id = hit?.dataset.chapter ?? "";
  if (id === current) return;
  current = id;
  for (const a of spies) {
    if (a.dataset.spy === id) a.setAttribute("aria-current", "true");
    else a.removeAttribute("aria-current");
  }
};
addEventListener("scroll", () => (queued ||= requestAnimationFrame(spy)), { passive: true });
spy();
