const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;
const SEARCH_ICON =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.6-3.6"/></svg>';

/* ---------- Header: background, progress, and the mark's routes running as you scroll ---------- */
// site.css drives the bar from a scroll timeline where the browser has one; only write it where it doesn't.
const bar = CSS.supports("animation-timeline: scroll()") ? null : $(".progress i");
const routes = $$(".top .mark .route");
let queued = 0;
function scrolled() {
  queued = 0;
  document.body.classList.toggle("scrolled", scrollY > 24);
  if (bar) {
    const room = document.documentElement.scrollHeight - innerHeight;
    bar.style.transform = `scaleX(${room > 0 ? Math.min(1, scrollY / room) : 0})`;
  }
  if (calm) return;
  for (const r of routes) r.style.strokeDashoffset = String(-(scrollY / 18));
}
addEventListener("scroll", () => (queued ||= requestAnimationFrame(scrolled)), { passive: true });
scrolled();

const menu = $(".menu");
if (menu) {
  addEventListener("click", (event) => {
    if (menu.open && (!menu.contains(event.target) || event.target.closest("a"))) menu.open = false;
  });
  addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || !menu.open) return;
    menu.open = false;
    $("summary", menu).focus();
  });
}

/* ---------- Copy buttons ---------- */
addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button) return;
  try {
    await navigator.clipboard.writeText(button.dataset.copy);
    button.dataset.done = "";
    const label = $("span", button);
    const was = label?.textContent;
    if (label) label.textContent = "Copied";
    setTimeout(() => {
      delete button.dataset.done;
      if (label) label.textContent = was;
    }, 1600);
  } catch {
    // Clipboard refused (insecure context or denied): select the text instead.
    const pre = button.closest(".code")?.querySelector("pre");
    if (pre) getSelection().selectAllChildren(pre);
  }
});

/* ---------- Search: Pagefind, in a palette ---------- */
let engine;
let attempts = 0;
function pagefind() {
  engine ??= import(`/pagefind/pagefind.js${attempts ? `?r=${attempts}` : ""}`).then(async (module) => {
    await module.options({ excerptLength: 22 });
    await module.init();
    return module;
  });
  return engine;
}
async function find(term) {
  try {
    const module = await pagefind();
    const response = await module.search(term);
    return await Promise.all(response.results.slice(0, 12).map((r) => r.data()));
  } catch (error) {
    engine = undefined;
    attempts++;
    throw error;
  }
}
/** Pagefind escapes the source text and wraps matches in mark elements; rebuild that safely. */
function excerpt(html) {
  const fragment = document.createDocumentFragment();
  const decoder = document.createElement("textarea");
  let parent = fragment;
  for (const part of html.split(/(<\/?mark>)/i)) {
    if (part.toLowerCase() === "<mark>") {
      parent = document.createElement("mark");
      fragment.append(parent);
    } else if (part.toLowerCase() === "</mark>") parent = fragment;
    else {
      decoder.innerHTML = part.replaceAll("<", "&lt;").replaceAll(">", "&gt;");
      parent.append(document.createTextNode(decoder.value));
    }
  }
  return fragment;
}

let dialog;
function palette() {
  if (dialog) return dialog;
  dialog = document.createElement("dialog");
  dialog.className = "palette";
  dialog.setAttribute("aria-label", "Search the docs");
  dialog.innerHTML = `<label class="q">${SEARCH_ICON}<span class="sr">Search</span><input type="search" placeholder="Search the docs: strict mode, workers.toml, circuit breaker…" autocomplete="off" spellcheck="false" aria-controls="hits" aria-autocomplete="list"></label><div class="hits" id="hits" role="listbox" aria-label="Results"><p class="note">Search the setup guides, operations docs and the full reference.</p></div><p class="keys"><span><kbd>↑</kbd> <kbd>↓</kbd> to move</span><span><kbd>Enter</kbd> to open</span><span><kbd>Esc</kbd> to close</span></p>`;
  document.body.append(dialog);
  const input = $("input", dialog);
  const hits = $(".hits", dialog);
  let selected = -1;
  let token = 0;
  const select = (i) => {
    const items = $$(".hit", hits);
    if (!items.length) return;
    selected = (i + items.length) % items.length;
    items.forEach((item, j) => item.setAttribute("aria-selected", String(j === selected)));
    items[selected].scrollIntoView({ block: "nearest" });
    input.setAttribute("aria-activedescendant", items[selected].id);
  };
  const note = (text) => {
    hits.replaceChildren();
    const p = document.createElement("p");
    p.className = "note";
    p.textContent = text;
    hits.append(p);
  };
  input.addEventListener("input", async () => {
    const term = input.value.trim();
    const mine = ++token;
    selected = -1;
    input.removeAttribute("aria-activedescendant");
    if (term.length < 2) return note("Search the setup guides, operations docs and the full reference.");
    try {
      const results = await find(term);
      if (mine !== token) return;
      if (!results.length) return note(`Nothing matches “${term}”.`);
      hits.replaceChildren(
        ...results.map((r, i) => {
          // The section with the most matches, not just the first one on the page.
          const best = [...(r.sub_results ?? [])].sort((a, b) => (b.locations?.length ?? 0) - (a.locations?.length ?? 0))[0];
          const a = document.createElement("a");
          a.className = "hit";
          a.id = `hit-${i}`;
          a.setAttribute("role", "option");
          a.href = best?.url ?? r.url;
          const where = document.createElement("small");
          where.textContent = r.meta?.title ?? "";
          const title = document.createElement("strong");
          title.textContent = best?.title ?? r.meta?.title ?? r.url;
          const p = document.createElement("p");
          p.append(excerpt(best?.excerpt ?? r.excerpt ?? ""));
          a.append(where, title, p);
          return a;
        }),
      );
    } catch {
      if (mine === token) note("Search didn’t load. Check your connection and try again.");
    }
  });
  input.addEventListener("keydown", (event) => {
    // A search field clears itself on the first Escape; the footer promises Escape closes the dialog.
    if (event.key === "Escape") (event.preventDefault(), dialog.close());
    else if (event.key === "ArrowDown") (event.preventDefault(), select(selected + 1));
    else if (event.key === "ArrowUp") (event.preventDefault(), select(selected - 1));
    else if (event.key === "Enter") {
      const item = $$(".hit", hits)[selected < 0 ? 0 : selected];
      if (item) location.href = item.href;
    }
  });
  hits.addEventListener("click", () => dialog.close());
  dialog.addEventListener("click", (event) => {
    if (event.target === dialog) dialog.close();
  });
  return dialog;
}
function openSearch() {
  const d = palette();
  if (!d.open) d.showModal();
  const input = $("input", d);
  input.select();
  void pagefind().catch(() => {});
}
for (const link of $$("[data-palette]"))
  link.addEventListener("click", (event) => {
    if (event.metaKey || event.ctrlKey || event.shiftKey) return;
    event.preventDefault();
    openSearch();
  });
addEventListener("keydown", (event) => {
  const typing = event.target.closest?.("input, textarea, select, [contenteditable]");
  if (typing || event.metaKey || event.ctrlKey || event.altKey) return;
  if (event.key === "/") {
    event.preventDefault();
    openSearch();
  }
});

/* ---------- Docs: mark the section being read ---------- */
const onpage = $$(".onpage a");
if (onpage.length) {
  const targets = onpage.map((a) => document.getElementById(decodeURIComponent(a.hash.slice(1)))).filter(Boolean);
  let pending = 0;
  const spy = () => {
    pending = 0;
    let current = targets[0];
    for (const t of targets) if (t.getBoundingClientRect().top < innerHeight * 0.3) current = t;
    for (const a of onpage) {
      if (a.hash.slice(1) === current?.id) a.setAttribute("aria-current", "true");
      else a.removeAttribute("aria-current");
    }
  };
  addEventListener("scroll", () => (pending ||= requestAnimationFrame(spy)), { passive: true });
  spy();
}

/* ---------- Docs on a phone: the page list is a swipeable row; start it at the current page ---------- */
const current = $(".rail a[aria-current]");
const rail = current?.closest(".rail");
if (rail && rail.scrollWidth > rail.clientWidth) {
  const at = current.getBoundingClientRect().left - rail.getBoundingClientRect().left;
  rail.scrollLeft += at - (rail.clientWidth - current.offsetWidth) / 2;
}
