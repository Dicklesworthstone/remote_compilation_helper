/** One rustc call through RABS: the buttons pick the state of its key, and the stylesheet draws the path. */
export default function mount(root: HTMLElement) {
  const box = root.querySelector<HTMLElement>(".rp");
  const live = root.querySelector<HTMLElement>("[data-live]");
  const buttons = [...root.querySelectorAll<HTMLButtonElement>("[data-seg=rabs] button")];
  if (!box) return;
  for (const b of buttons)
    b.addEventListener("click", () => {
      const state = b.dataset.v!;
      if (box.dataset.state === state) return;
      box.dataset.state = state;
      for (const o of buttons) o.setAttribute("aria-pressed", String(o === b));
      const pane = box.querySelector<HTMLElement>(`.rp-state[data-for="${state}"]`);
      // One sentence per part of the pane, each ending once: a part that ends with its own full stop doesn't get a second.
      if (live && pane)
        live.textContent = `${[...pane.children]
          .map((e) => (e.textContent ?? "").trim().replace(/[.:;,]+$/, ""))
          .filter(Boolean)
          .join(". ")}.`;
    });
}
