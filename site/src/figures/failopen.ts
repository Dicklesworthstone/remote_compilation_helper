/** Failure scenarios: pick one, and switch between the default mode and strict mode. */
export default function mount(root: HTMLElement) {
  const picks = [...root.querySelectorAll<HTMLButtonElement>("[data-scenario]")];
  const cases = [...root.querySelectorAll<HTMLElement>("[data-case]")];
  let mode = "normal";
  let id = picks[0]!.dataset.scenario!;
  const show = () => {
    for (const p of picks) p.setAttribute("aria-pressed", String(p.dataset.scenario === id));
    for (const c of cases) c.classList.toggle("on", c.dataset.case === id);
    root.dataset.mode = mode;
    for (const b of root.querySelectorAll("[data-seg=mode] button")) b.setAttribute("aria-pressed", String((b as HTMLElement).dataset.v === mode));
  };
  for (const p of picks)
    p.addEventListener("click", () => {
      id = p.dataset.scenario!;
      show();
    });
  for (const b of root.querySelectorAll<HTMLButtonElement>("[data-seg=mode] button"))
    b.addEventListener("click", () => {
      mode = b.dataset.v!;
      show();
    });
  show();
}
