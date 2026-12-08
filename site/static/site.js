const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];
// Read on every use, so turning reduced motion on or off mid-visit takes effect at once.
const calm = matchMedia("(prefers-reduced-motion: reduce)");
const SEARCH_ICON =
  '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.6-3.6"/></svg>';

/* ---------- Header: background, progress, and the mark's routes running as you scroll ---------- */
// site.css drives the bar from a scroll timeline where the browser has one; only write it where it doesn't.
const bar = CSS.supports("animation-timeline: scroll()") ? null : $(".progress i");
const mark = $(".top .mark");
const routes = mark ? $$(".route", mark) : [];
const place = () => {
  for (const r of routes) r.style.strokeDashoffset = String(-(scrollY / 18));
};
// Moving the SVG's dashes makes Chrome repaint the whole page on every scroll frame. So while the page moves, a canvas
// laid over the mark draws them (a canvas update repaints nothing else); 150 ms after the last scroll frame the SVG
// takes the same offset back and the canvas hides, so the mark at rest is the SVG's own pixels. With reduced motion on,
// the dashes stay where they are, and the canvas waits for the first scroll after it is turned off.
const draws = () => (routes.length ? routeCanvas(mark, routes) : null);
let dashes = calm.matches ? undefined : draws();
let queued = 0;
let moving = 0;
let refit = false;
function header() {
  document.body.classList.toggle("scrolled", scrollY > 24);
  if (bar) {
    const room = document.documentElement.scrollHeight - innerHeight;
    bar.style.transform = `scaleX(${room > 0 ? Math.min(1, scrollY / room) : 0})`;
  }
}
function scrolled() {
  queued = 0;
  // With reduced motion on, the dashes hold still; a run already under way still settles back into the SVG.
  if (!calm.matches) {
    if (dashes === undefined) dashes = draws();
    if (dashes) {
      // First, before header() writes styles: on a scroll's first frame this reads where the mark is.
      dashes(-(scrollY / 18), !moving || refit);
      refit = false;
      clearTimeout(moving);
      moving = setTimeout(settle, 150);
    } else place();
  }
  header();
}
function settle() {
  moving = 0;
  place();
  mark.parentElement.classList.remove("running");
}
addEventListener("scroll", () => (queued ||= requestAnimationFrame(scrolled)), { passive: true });
addEventListener("resize", () => (refit = true), { passive: true });
header();
if (!calm.matches) place();
// When reduced motion is turned off, the SVG's dashes take the offset for where the page is now, so the canvas (made on
// the next scroll if there isn't one yet) starts at the SVG's phase instead of jumping to it.
calm.addEventListener("change", () => calm.matches || place());

/**
 * A canvas over the mark that strokes its routes as the SVG does (same paths, stroke and dash pattern) at a given dash
 * offset, kept off the nodes the SVG paints over the routes' ends. Returns draw(offset, fresh) (fresh: a scroll's first
 * frame, which measures the mark and shows the canvas), or null without a 2D canvas.
 */
function routeCanvas(svg, paths) {
  const canvas = document.createElement("canvas");
  canvas.className = "run";
  canvas.setAttribute("aria-hidden", "true");
  svg.after(canvas);
  const pen = canvas.getContext("2d");
  if (!pen) return null;
  const lines = paths.map((p) => new Path2D(p.getAttribute("d")));
  let dpr = 0;
  const fit = () => {
    // One canvas pixel per device pixel: the size of the canvas's box once rounded to the pixel grid. The canvas
    // shares the SVG's top-left corner, so both snap to the same pixel; draw with the SVG's viewBox transform.
    dpr = devicePixelRatio;
    const at = svg.getBoundingClientRect();
    const own = canvas.getBoundingClientRect();
    const px = (v) => Math.round(v * dpr);
    // Setting the size also resets the context (transform, clip, styles), so each fit starts clean.
    canvas.width = px(own.right) - px(own.left);
    canvas.height = px(own.bottom) - px(own.top);
    const view = svg.viewBox.baseVal;
    const w = at.width * dpr;
    const h = at.height * dpr;
    const k = Math.min(w / view.width, h / view.height); // preserveAspectRatio: xMidYMid meet
    const x = (at.left - own.left) * dpr + (w - view.width * k) / 2 - view.x * k;
    const y = (at.top - own.top) * dpr + (h - view.height * k) / 2 - view.y * k;
    pen.setTransform(k, 0, 0, k, x, y);
    const look = getComputedStyle(paths[0]);
    pen.strokeStyle = look.stroke;
    pen.lineWidth = parseFloat(look.strokeWidth);
    pen.lineCap = look.strokeLinecap;
    pen.lineJoin = look.strokeLinejoin;
    pen.miterLimit = parseFloat(look.strokeMiterlimit);
    pen.setLineDash(look.strokeDasharray.split(/[\s,]+/).map(parseFloat));
    const keep = new Path2D();
    keep.rect(view.x - view.width, view.y - view.height, view.width * 3, view.height * 3);
    for (const node of svg.querySelectorAll(".node")) {
      const b = node.getBBox();
      keep.rect(b.x, b.y, b.width, b.height);
    }
    pen.clip(keep, "evenodd");
  };
  return (offset, fresh) => {
    if (fresh || devicePixelRatio !== dpr) fit();
    else {
      pen.save();
      pen.setTransform(1, 0, 0, 1, 0, 0);
      pen.clearRect(0, 0, canvas.width, canvas.height);
      pen.restore();
    }
    pen.lineDashOffset = offset;
    for (const line of lines) pen.stroke(line);
    if (fresh) svg.parentElement.classList.add("running");
  };
}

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
// One timer per button, so a second click restarts it instead of leaving "Copied" behind. The button's name comes from
// its aria-label, which the visible label doesn't change, so a status line says it to screen readers.
const copied = new WeakMap();
let said;
let hush = 0;
addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button) return;
  try {
    await navigator.clipboard.writeText(button.dataset.copy);
    button.dataset.done = "";
    const label = $("span", button);
    if (label) {
      label.dataset.label ??= label.textContent;
      label.textContent = "Copied";
    }
    clearTimeout(copied.get(button));
    copied.set(
      button,
      setTimeout(() => {
        delete button.dataset.done;
        if (label) label.textContent = label.dataset.label;
      }, 1600),
    );
    if (!said) {
      said = document.createElement("p");
      said.className = "sr";
      said.setAttribute("role", "status");
      document.body.append(said);
    }
    // Emptied first, so a second copy is announced again; and emptied when the button's label goes back, so the line
    // isn't left saying "Copied" for whoever reads the page later.
    said.textContent = "";
    setTimeout(() => (said.textContent = "Copied to the clipboard"), 100);
    clearTimeout(hush);
    hush = setTimeout(() => (said.textContent = ""), 1600);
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
  // The listbox holds only the results; the note beside it says why there are none, and is a status line, so a screen
  // reader hears "Nothing matches" as the reader types.
  dialog.innerHTML = `<label class="q">${SEARCH_ICON}<span class="sr">Search</span><input type="search" placeholder="Search the docs: strict mode, workers.toml, circuit breaker…" autocomplete="off" spellcheck="false" aria-controls="hits" aria-autocomplete="list"></label><div class="hits"><p class="note" role="status">Search the setup guides, operations docs and the full reference.</p><div id="hits" role="listbox" aria-label="Results" hidden></div></div><p class="keys"><span><kbd>↑</kbd> <kbd>↓</kbd> to move</span><span><kbd>Enter</kbd> to open</span><span><kbd>Esc</kbd> to close</span></p>`;
  document.body.append(dialog);
  const input = $("input", dialog);
  const hits = $("#hits", dialog);
  const told = $(".note", dialog);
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
    hits.hidden = true;
    // Written only when it changes: setting a status line's text, even to the same words, can have it read out again.
    if (told.textContent !== text) told.textContent = text;
    told.hidden = false;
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
      told.hidden = true;
      hits.hidden = false;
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
      // A click, as a pointer would: it follows the link and closes the dialog, which matters for a hit on this page.
      $$(".hit", hits)[selected < 0 ? 0 : selected]?.click();
    }
  });
  hits.addEventListener("click", (event) => event.target.closest(".hit") && dialog.close());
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
// The section being read is the last whose heading is above 30% of the window's height. Reading the headings' places on
// every scroll frame would make the browser lay the page out first, so where each sits in the page is read only when the
// layout changes: a ResizeObserver on the page reports that after a layout that happens anyway. A scroll then only
// compares those places with scrollY, read in the scroll event (the browser sends one per frame). Reading scrollY
// brings style and layout up to date first; on a docs page nothing has changed them by the scroll event, so this read
// costs nothing, while the header's read in an animation frame comes after the progress bar's scroll animation has
// moved (measured, perf pass 7). The home page's chapter marker reads in an animation frame instead, where that
// measured cheaper (src/client/home.ts).
const onpage = $$(".onpage a");
if (onpage.length) {
  const targets = onpage.map((a) => document.getElementById(decodeURIComponent(a.hash.slice(1)))).filter(Boolean);
  let tops = [];
  let line = 0;
  let marked;
  const spy = () => {
    const y = scrollY;
    let current = targets[0];
    targets.forEach((t, i) => {
      if (tops[i] - y < line) current = t;
    });
    if (current === marked) return;
    marked = current;
    for (const a of onpage) {
      if (a.hash.slice(1) === current?.id) a.setAttribute("aria-current", "true");
      else a.removeAttribute("aria-current");
    }
  };
  const measure = () => {
    const y = scrollY;
    tops = targets.map((t) => t.getBoundingClientRect().top + y);
    line = innerHeight * 0.3;
    spy();
  };
  const layout = new ResizeObserver(measure);
  layout.observe(document.body);
  if (targets[0]?.closest("article")) layout.observe(targets[0].closest("article"));
  // A phone's toolbar can change the window's height without changing the page.
  addEventListener("resize", measure, { passive: true });
  addEventListener("scroll", spy, { passive: true });
}

/* ---------- Docs on a phone: the page list is a swipeable row; start it at the current page ---------- */
// Centring measures the row, and the web fonts change its links' widths when they arrive. A ResizeObserver on the links
// reports after the first layout and again after the one where the fonts swap in, before either is painted, so the
// current page is centred from the first frame and stays centred through the swap. Once the reader touches the row,
// it stays where they put it.
const current = $(".rail a[aria-current]");
const rail = current?.closest(".rail");
if (rail) {
  const center = () => {
    if (rail.scrollWidth <= rail.clientWidth) return;
    const at = current.getBoundingClientRect().left - rail.getBoundingClientRect().left;
    rail.scrollLeft += at - (rail.clientWidth - current.offsetWidth) / 2;
  };
  const widths = new ResizeObserver(center);
  for (const a of $$("a", rail)) widths.observe(a);
  for (const type of ["pointerdown", "wheel", "keydown", "focusin"]) rail.addEventListener(type, () => widths.disconnect(), { passive: true, once: true });
}
