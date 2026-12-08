/** The round trip, one step at a time. Without scripts every step is shown in order. */
export default function mount(root: HTMLElement) {
  const tabs = [...root.querySelectorAll<HTMLButtonElement>("[data-step]")];
  const panels = [...root.querySelectorAll<HTMLElement>("[data-panel]")];
  const lane = root.querySelector<HTMLElement>("[data-lane]");
  const count = root.querySelector<HTMLElement>("[data-at]");
  const prev = root.querySelector<HTMLButtonElement>("[data-prev]");
  const nextLabel = root.querySelector<HTMLElement>("[data-next] span");
  let at = 0;
  const go = (i: number, focus = false) => {
    at = (i + tabs.length) % tabs.length;
    tabs.forEach((t, j) => {
      t.setAttribute("aria-selected", String(j === at));
      t.tabIndex = j === at ? 0 : -1;
      t.classList.toggle("past", j < at);
    });
    panels.forEach((p, j) => p.classList.toggle("on", j === at));
    if (lane) lane.dataset.where = tabs[at]!.dataset.where!;
    if (count) count.textContent = `${at + 1} of ${tabs.length}`;
    // The buttons stop at the ends: Back does nothing on step one, and the last step offers a fresh start.
    if (prev) {
      // A disabled button drops keyboard focus to the page; hand it to Next first.
      if (at === 0 && document.activeElement === prev) root.querySelector<HTMLButtonElement>("[data-next]")?.focus();
      prev.disabled = at === 0;
    }
    if (nextLabel) nextLabel.textContent = at === tabs.length - 1 ? "Start over" : "Next";
    if (focus) tabs[at]!.focus();
    // On a phone the steps are a swipeable row; keep the current one in it, without moving the page.
    const strip = tabs[at]!.closest<HTMLElement>(".steps");
    if (strip && strip.scrollWidth > strip.clientWidth) {
      const t = tabs[at]!.getBoundingClientRect();
      const s = strip.getBoundingClientRect();
      const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
      if (t.left < s.left || t.right > s.right) strip.scrollBy({ left: t.left - s.left - 12, behavior: calm ? "instant" : "smooth" });
    }
  };
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => go(i));
    t.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown" || e.key === "ArrowRight") (e.preventDefault(), go(at + 1, true));
      if (e.key === "ArrowUp" || e.key === "ArrowLeft") (e.preventDefault(), go(at - 1, true));
      if (e.key === "Home") (e.preventDefault(), go(0, true));
      if (e.key === "End") (e.preventDefault(), go(tabs.length - 1, true));
    });
  });
  prev?.addEventListener("click", () => go(Math.max(0, at - 1)));
  root.querySelector("[data-next]")?.addEventListener("click", () => go(at === tabs.length - 1 ? 0 : at + 1));
  go(0);
}
