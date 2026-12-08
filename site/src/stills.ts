/**
 * Pictures photographed in Chrome from a local build:
 *
 * - the hero's posters, media/hero.webp (desktop) and media/hero-tall.webp (phone): the live scene's frame, which the
 *   page shows until its canvases have drawn, and to readers without scripts;
 * - share cards, `{id}.jpg` at 1200 × 630 for Open Graph and `{id}-x.jpg` at 1200 × 600 for X, in media/share/, with
 *   a record of the design each was photographed from (cards.json, which the build's check compares). The designs are
 *   in cards.ts.
 *
 * It photographs from out/ (the stylesheets, the fonts and, for the posters, the home page), so the site is written
 * first; `bun run build` would stop at its check on a card that is missing or older than its design:
 *
 *   bun src/build.ts && bun run stills cards && bun run build
 *
 * Arguments narrow the run: `posters`, `cards`, or card ids (`home docs-rabs`). With none, it makes everything,
 * posters included, and the posters come out a little different on every run.
 */
import { existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { chromium, type Page } from "playwright-core";
import type { Card } from "./cards";
import * as F from "./facts";
import type { Answer } from "./figures/classifier";
// The rest load engine/pkg/, which facts.ts has just checked is built.
const { classify, initSync } = await import("../engine/pkg/classifier.js");
const { CSS, cards, fit, page: cardPage, SIZES } = await import("./cards");
const { cardDigest, recordFile } = await import("./card-record");
const { POSTERS } = await import("./home");

const root = resolve(import.meta.dir, "..");
const out = join(root, "out");
const dir = join(root, "media/share");
mkdirSync(dir, { recursive: true });

initSync({ module: readFileSync(join(F.engine.dir, "classifier_bg.wasm")) });
const ask = (cmd: string) => JSON.parse(classify(cmd)) as Answer;
const all = cards(ask);
const byId = new Map(all.map((k) => [k.id, k]));
const only = process.argv.slice(2);
for (const name of only)
  if (name !== "posters" && name !== "cards" && !byId.has(name)) throw new Error(`stills: no card or set called "${name}" (try posters, cards, or one of ${[...byId.keys()].join(", ")})`);
const wantPosters = !only.length || only.includes("posters");
const wanted = all.filter((k) => !only.length || only.includes("cards") || only.includes(k.id));

const server = Bun.serve({
  port: 0,
  hostname: "127.0.0.1",
  fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === "/__card.css") return new Response(CSS, { headers: { "content-type": "text/css" } });
    const m = url.pathname.match(/^\/__card\/([\w-]+)$/);
    if (m) {
      const k = byId.get(m[1]!);
      if (!k) return new Response("No such card", { status: 404 });
      return new Response(cardPage(k, Number(url.searchParams.get("h"))), { headers: { "content-type": "text/html" } });
    }
    // A file in out/; a malformed escape or a path that leaves out/ is not found.
    let path: string;
    try {
      path = resolve(out, `.${decodeURIComponent(url.pathname)}`);
    } catch {
      return new Response("Not found", { status: 404 });
    }
    if (path !== out && !path.startsWith(out + sep)) return new Response("Not found", { status: 404 });
    if (existsSync(path) && statSync(path).isDirectory()) path = join(path, "index.html");
    if (!existsSync(path)) return new Response("Not found", { status: 404 });
    const headers: Record<string, string> = {};
    if (path.endsWith(".wasm")) headers["content-type"] = "application/wasm";
    return new Response(Bun.file(path), { headers });
  },
});
const base = `http://127.0.0.1:${server.port}`;
const browser = await chromium.launch({ channel: "chrome", args: ["--use-gl=angle", "--use-angle=metal", "--enable-gpu", "--ignore-gpu-blocklist"] });

async function shoot(page: Page, name: string, h: number) {
  const { size, fits } = await page.evaluate(fit);
  if (!fits) throw new Error(`stills: ${name} headline and copy do not fit the card, even at ${size}px`);
  if (size < 56) console.warn(`stills: ${name} headline shrank to ${size}px to fit`);
  const bad = await page.evaluate(() => {
    const art = document.querySelector<HTMLElement>(".c-art")!;
    const card = document.querySelector<HTMLElement>(".sc")!.getBoundingClientRect();
    const r = art.getBoundingClientRect();
    if (art.scrollWidth > art.clientWidth + 1) return `${art.scrollWidth - art.clientWidth} px too wide`;
    // Anything inside the panel that spills past its edges.
    for (const el of art.querySelectorAll<HTMLElement>("*")) {
      const e = el.getBoundingClientRect();
      if (e.width && (e.right > r.right + 1 || e.left < r.left - 1)) return `${el.className || el.tagName} spills sideways`;
    }
    return art.scrollHeight > art.clientHeight + 1 || r.top < card.top - 1 || r.bottom > card.bottom + 1 ? `${Math.round(r.height)} px tall art` : "";
  });
  if (bad) throw new Error(`stills: ${name} art does not fit the card (${bad})`);
  const jpg = await page.screenshot({ type: "jpeg", quality: 90, clip: { x: 0, y: 0, width: 1200, height: h } });
  writeFileSync(join(dir, `${name}.jpg`), jpg);
}

const files = (k: Card) =>
  [
    [k.id, SIZES.og],
    [`${k.id}-x`, SIZES.x],
  ] as const;

/** Encodes a PNG as WebP in the page's own canvas, so no image library is needed. */
async function webp(page: Page, png: Buffer, quality: number) {
  const data = await page.evaluate(
    async ([src, q]) => {
      const img = new Image();
      img.src = `data:image/png;base64,${src}`;
      await img.decode();
      const c = document.createElement("canvas");
      c.width = img.width;
      c.height = img.height;
      c.getContext("2d")!.drawImage(img, 0, 0);
      return c.toDataURL("image/webp", q).split(",")[1]!;
    },
    [png.toString("base64"), quality] as const,
  );
  return Buffer.from(data, "base64");
}

try {
  /*
   * The hero's posters: the scene as the page lays it out at each size, with the copy, console and pins hidden but
   * still in place, so the scene leaves room for them just as it does live.
   */
  // The wide one is the 1440 × 900 layout: shown cover-fit and anchored right, its scene lands within a few pixels of
  // the live one at that size and at 1920 × 1080, the two commonest desktop screens.
  for (const [kind, w, h, scale] of wantPosters
    ? ([
        ["wide", 1440, 900, 4 / 3],
        ["tall", 390, 844, 2],
      ] as const)
    : []) {
    const poster = POSTERS[kind];
    const page = await browser.newPage({ viewport: { width: w, height: h }, deviceScaleFactor: scale, isMobile: kind === "tall", hasTouch: kind === "tall" });
    page.on("pageerror", (e) => console.error(`stills: the ${kind} poster page: ${e.message}`));
    await page.goto(`${base}/`, { waitUntil: "load" });
    await page.addStyleTag({
      content: `header.top,.skip,.hero-copy,.console-wrap{visibility:hidden!important}.pins,.hero-scene picture{display:none!important}.hero-scene::after{content:none!important}html{scroll-behavior:auto!important}`,
    });
    await page.waitForSelector("#fig-storm[data-live]");
    await page.evaluate(() => document.fonts.ready);
    // On a phone the scene starts below the fold; a screenshot only reaches what is on screen.
    await page.evaluate(() => document.querySelector(".hero-scene")!.scrollIntoView({ block: "center", behavior: "instant" }));
    // Let the model run until builds are in flight both ways.
    await page.waitForTimeout(2600);
    const box = (await page.locator(".hero-scene").boundingBox())!;
    if (box.y < 0 || box.y + box.height > h + 0.5) throw new Error(`stills: the ${kind} poster's scene is not all on screen`);
    const size = [Math.round(box.width * scale), Math.round(box.height * scale)];
    if (size[0] !== poster.w || size[1] !== poster.h) throw new Error(`stills: the ${kind} poster is ${size.join("×")}, but home.ts says ${poster.w}×${poster.h}`);
    const png = await page.screenshot({ type: "png", clip: box });
    // The poster shares the first second of the network with the CSS, so it is kept small; the canvas replaces it.
    const out = await webp(page, png, 0.62);
    writeFileSync(join(root, poster.file), out);
    console.log(`stills: ${poster.file} ${poster.w}×${poster.h}, ${(out.length / 1024).toFixed(0)} KB`);
    await page.close();
  }

  /* The home card, the docs library and every docs page. */
  // What each card was photographed from: kept for the cards not shot this run, dropped for cards that no longer exist.
  const record: Record<string, string> = {};
  try {
    for (const [id, digest] of Object.entries(JSON.parse(readFileSync(recordFile, "utf8")) as Record<string, string>)) if (byId.has(id)) record[id] = digest;
  } catch {}
  for (const k of wanted) {
    for (const [name, h] of files(k)) {
      const page = await browser.newPage({ viewport: { width: 1200, height: h }, deviceScaleFactor: 1 });
      page.on("pageerror", (e) => console.error(`stills: ${name}: ${e.message}`));
      await page.goto(`${base}/__card/${k.id}?h=${h}`, { waitUntil: "load" });
      await page.evaluate(() => document.fonts.ready);
      await shoot(page, name, h);
      await page.close();
    }
    record[k.id] = cardDigest(k);
    writeFileSync(recordFile, `${JSON.stringify(Object.fromEntries(Object.entries(record).sort()), null, 2)}\n`);
  }
  if (wanted.length) console.log(`stills: ${wanted.length * 2} share cards in media/share/ (${wanted.length} pages × 1200×630 and 1200×600)`);
} finally {
  await browser.close();
  server.stop(true);
}
