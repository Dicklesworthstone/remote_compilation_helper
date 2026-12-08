/**
 * Checks the built site in out/: every internal link and asset resolves, every in-page anchor exists, every page has
 * its share card and each card is as new as its design, and search indexed the docs. Exits nonzero with the list of
 * problems.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { brotliDecompressSync } from "node:zlib";
import * as F from "./facts";
import type { Answer } from "./figures/classifier";
// The rest load engine/pkg/, which facts.ts has just checked is built.
const { classify, initSync } = await import("../engine/pkg/classifier.js");
const { cards } = await import("./cards");
const { cardDigest, recordFile } = await import("./card-record");

const out = resolve(import.meta.dir, "../out");
const problems: string[] = [];
const pages = new Map<string, string>();
function walk(dir: string) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) walk(p);
    else if (name.endsWith(".html")) pages.set("/" + p.slice(out.length + 1).replace(/index\.html$/, ""), readFileSync(p, "utf8"));
  }
}
walk(out);

const ids = new Map<string, Set<string>>();
for (const [path, html] of pages) ids.set(path, new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]!)));

/** A JPEG's pixel size, from its first start-of-frame marker. */
function jpegSize(b: Uint8Array) {
  if (b[0] !== 0xff || b[1] !== 0xd8) return undefined;
  for (let i = 2; i + 9 < b.length; ) {
    if (b[i] !== 0xff) return undefined;
    const marker = b[i + 1]!;
    const len = (b[i + 2]! << 8) | b[i + 3]!;
    if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc)
      return { h: (b[i + 5]! << 8) | b[i + 6]!, w: (b[i + 7]! << 8) | b[i + 8]! };
    i += 2 + len;
  }
  return undefined;
}

function exists(path: string) {
  let p: string;
  try {
    p = join(out, decodeURIComponent(path));
  } catch {
    return false;
  }
  if (!existsSync(p)) return false;
  return statSync(p).isDirectory() ? existsSync(join(p, "index.html")) : true;
}
/** The page an address names, as `pages` keys it: `/docs/x`, `/docs/x/` and `/docs/x/index.html` are all `/docs/x/`. */
function pageKey(path: string) {
  const bare = path.replace(/index\.html$/, "");
  if (bare.endsWith("/")) return bare;
  return statSync(join(out, decodeURIComponent(bare))).isDirectory() ? `${bare}/` : bare;
}

/** Where link previews are fetched from: the site, or the preview host a build was made for (layout.ts `host`). */
const site = process.env.SITE_ORIGIN?.replace(/\/$/, "") || "https://rch-tool.com";
/** build.ts's content hash, which a share card's `?v=` must carry so that a new card never hides behind a cached one. */
const contentHash = (data: Uint8Array) => new Bun.CryptoHasher("sha256").update(data).digest("hex").slice(0, 10);
const meta = (html: string, key: string) => html.match(new RegExp(`<meta (?:property|name)="${key}" content="([^"]*)"`))?.[1];

/**
 * A page's link preview, as Open Graph and X read it: absolute https addresses on the site, a hash that matches the
 * file, the declared size and type true of the JPEG, X's large card with its 2:1 variant, and alt text within X's limit.
 * Sizes stay under what WhatsApp (300 KB) and X (5 MB) will fetch.
 */
function shareCard(page: string, html: string) {
  for (const key of ["og:title", "og:description", "twitter:title", "twitter:description"])
    if (!meta(html, key)) problems.push(`${page}: no ${key}`);
  if (meta(html, "twitter:card") !== "summary_large_image") problems.push(`${page}: twitter:card is ${meta(html, "twitter:card") ?? "missing"}, not summary_large_image`);
  if (meta(html, "og:image:type") !== "image/jpeg") problems.push(`${page}: og:image:type is ${meta(html, "og:image:type") ?? "missing"}, not image/jpeg`);
  const declared = { w: Number(meta(html, "og:image:width")), h: Number(meta(html, "og:image:height")) };
  for (const [key, h, suffix, limit] of [
    ["og:image", 630, ".jpg", 300 * 1024],
    ["twitter:image", 600, "-x.jpg", 5 * 1024 * 1024],
  ] as const) {
    const url = meta(html, key);
    if (!url) {
      problems.push(`${page}: no ${key}`);
      continue;
    }
    if (!url.startsWith(`${site}/media/share/`)) {
      problems.push(`${page}: ${key} ${url} is not an absolute address under ${site}/media/share/`);
      continue;
    }
    const { pathname, searchParams } = new URL(url);
    if (!pathname.endsWith(suffix) || (suffix === ".jpg" && pathname.endsWith("-x.jpg"))) problems.push(`${page}: ${key} should be the ${suffix === ".jpg" ? "1200 × 630" : "1200 × 600"} card, not ${pathname}`);
    if (!exists(pathname)) {
      problems.push(`${page}: share card missing (${pathname}); run \`bun run stills cards\``);
      continue;
    }
    const bytes = readFileSync(join(out, pathname));
    if (searchParams.get("v") !== contentHash(bytes)) problems.push(`${page}: ${key} ?v=${searchParams.get("v")} is not the hash of ${pathname} (${contentHash(bytes)})`);
    const size = jpegSize(bytes);
    if (size?.w !== 1200 || size.h !== h) problems.push(`${page}: ${key} is ${size ? `${size.w}×${size.h}` : "not a JPEG"}, not 1200×${h}`);
    if (key === "og:image" && size && (declared.w !== size.w || declared.h !== size.h)) problems.push(`${page}: og:image:width/height say ${declared.w}×${declared.h}, the file is ${size.w}×${size.h}`);
    if (bytes.length > limit) problems.push(`${page}: ${key} is ${Math.round(bytes.length / 1024)} KB, over ${Math.round(limit / 1024)} KB`);
  }
  const alt = meta(html, "og:image:alt");
  if (!alt || alt.length < 20) problems.push(`${page}: share card has no alt text`);
  else if (alt.length > 420) problems.push(`${page}: share card alt text is ${alt.length} characters; X keeps 420`);
  if (meta(html, "twitter:image:alt") !== alt) problems.push(`${page}: twitter:image:alt differs from og:image:alt`);
  const ogUrl = meta(html, "og:url");
  if (page !== "/404.html" && ogUrl !== `${site}${page}`) problems.push(`${page}: og:url is ${ogUrl ?? "missing"}, not ${site}${page}`);
}

/** One address a page links or loads: it resolves, its `?v=` is its file's hash, and its anchor is on the page it names. */
function reference(page: string, raw: string) {
  if (/^(https?:|mailto:|data:)/.test(raw)) return;
  const [pathPart, hash] = raw.split("#") as [string, string | undefined];
  const path = (pathPart || page).split("?")[0]!;
  if (!exists(path)) {
    problems.push(`${page}: broken link ${raw}`);
    return;
  }
  // worker.js lets browsers keep a `?v=` file for a year only when this hash matches, so a stale one loses its caching.
  const v = new URLSearchParams(pathPart.split("?")[1] ?? "").get("v");
  if (v && v !== contentHash(readFileSync(join(out, path)))) problems.push(`${page}: ${raw} ?v= is not the hash of ${path}`);
  if (hash) {
    const set = ids.get(pageKey(path));
    if (set && !set.has(decodeURIComponent(hash))) problems.push(`${page}: missing anchor ${raw}`);
  }
}

// The fonts' preloads help only when they name the address the stylesheet asks for, `?v=` and all.
const fontsInCss = new Set([...readFileSync(join(out, "site.css"), "utf8").matchAll(/url\(\s*["']?(\/fonts\/[^"')]+)["']?\s*\)/g)].map((m) => m[1]!));

for (const [page, html] of pages) {
  for (const m of html.matchAll(/\s(?:href|src)="([^"]+)"/g)) reference(page, m[1]!.replaceAll("&amp;", "&"));
  // Each candidate of a srcset (`<source>`, `<img>`, a preload's imagesrcset) is an address followed by its descriptor.
  for (const m of html.matchAll(/\s(?:srcset|imagesrcset)="([^"]+)"/g))
    for (const candidate of m[1]!.replaceAll("&amp;", "&").split(/,\s+/)) reference(page, candidate.trim().split(/\s+/)[0]!);
  for (const m of html.matchAll(/<link\b[^>]*\bas="font"[^>]*>/g)) {
    const href = m[0].match(/\shref="([^"]+)"/)?.[1]?.replaceAll("&amp;", "&");
    if (!href || !fontsInCss.has(href)) problems.push(`${page}: font preload ${href} is not an address site.css uses (${[...fontsInCss].join(", ")})`);
  }
  shareCard(page, html);
  const canonical = html.match(/<link rel="canonical" href="([^"]+)"/)?.[1];
  if (page === "/404.html") {
    if (canonical || !html.includes('<meta name="robots" content="noindex">')) problems.push(`${page}: should be noindex, with no canonical address`);
  } else if (canonical !== `https://rch-tool.com${page}`) problems.push(`${page}: canonical address is ${canonical ?? "missing"}`);
  if (!/<h1[\s>]/.test(html)) problems.push(`${page}: no h1`);
}

// worker.js sends a file's brotli copy in its place, so each copy must be exactly that file.
for (const file of readdirSync(out, { recursive: true, encoding: "utf8" }))
  if (file.endsWith(".br")) {
    const original = join(out, file.slice(0, -3));
    if (!existsSync(original) || !Buffer.from(brotliDecompressSync(readFileSync(join(out, file)))).equals(readFileSync(original))) problems.push(`${file} is not ${file.slice(0, -3)}, compressed`);
  }

// stills.ts records the design each card was photographed from; one whose design has changed since needs a new picture.
{
  initSync({ module: readFileSync(join(F.engine.dir, "classifier_bg.wasm")) });
  const ask = (cmd: string) => JSON.parse(classify(cmd)) as Answer;
  let record: Record<string, string> = {};
  try {
    record = JSON.parse(readFileSync(recordFile, "utf8")) as Record<string, string>;
  } catch {}
  const all = cards(ask);
  const stale = all.filter((k) => record[k.id] !== cardDigest(k)).map((k) => k.id);
  if (stale.length)
    problems.push(
      `share cards are stale (${stale.join(" ")}): their design changed after they were photographed; run \`bun run stills ${stale.length === all.length ? "cards" : stale.join(" ")}\`, then \`bun run build\``,
    );
}

if (!existsSync(join(out, "pagefind/pagefind.js"))) problems.push("search index missing (pagefind did not run)");
if (!readdirSync(join(out, "assets")).some((f) => f.endsWith(".wasm"))) problems.push("classifier engine missing from assets");

if (problems.length) {
  console.error(`check: ${problems.length} problem(s)\n  ${problems.join("\n  ")}`);
  process.exit(1);
}
console.log(`check: ${pages.size} pages, every link, anchor, asset and share card resolves.`);
