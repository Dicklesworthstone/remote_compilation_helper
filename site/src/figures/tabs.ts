/** A terminal with tabs: captured command output. Without scripts every panel is shown. */
export default function mount(root: HTMLElement) {
  const tabs = [...root.querySelectorAll<HTMLButtonElement>("[role=tab]")];
  const panels = [...root.querySelectorAll<HTMLElement>("[role=tabpanel]")];
  let at = 0;
  const go = (i: number, focus = false) => {
    at = (i + tabs.length) % tabs.length;
    tabs.forEach((t, j) => {
      t.setAttribute("aria-selected", String(j === at));
      t.tabIndex = j === at ? 0 : -1;
    });
    panels.forEach((p, j) => (p.hidden = j !== at));
    if (focus) tabs[at]!.focus();
  };
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => go(i));
    t.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight") (e.preventDefault(), go(at + 1, true));
      if (e.key === "ArrowLeft") (e.preventDefault(), go(at - 1, true));
      if (e.key === "Home") (e.preventDefault(), go(0, true));
      if (e.key === "End") (e.preventDefault(), go(tabs.length - 1, true));
    });
  });
  go(0);
}
