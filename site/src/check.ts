/**
 * Checks the built site in out/: every internal link and asset resolves, every in-page anchor exists, every page has
 * its share card, and search indexed the docs. Exits nonzero with the list of problems.
 */
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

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
  const p = join(out, decodeURIComponent(path));
  if (!existsSync(p)) return false;
  return statSync(p).isDirectory() ? existsSync(join(p, "index.html")) : true;
}

/** Where link previews are fetched from: the site, or the preview host a build was made for (layout.ts `host`). */
const site = process.env.SITE_ORIGIN?.replace(/\/$/, "") || "https://rch-tool.com";
/** build.ts's content hash, which a share card's `?v=` must carry so that a new card never hides behind a cached one. */
const contentHash = (data: Uint8Array) => Bun.hash(data).toString(16).padStart(16, "0").slice(0, 10);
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
      problems.push(`${page}: share card missing (${pathname}); run \`bun run stills\``);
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

for (const [page, html] of pages) {
  for (const m of html.matchAll(/\s(?:href|src)="([^"]+)"/g)) {
    const raw = m[1]!.replaceAll("&amp;", "&");
    if (/^(https?:|mailto:|data:)/.test(raw)) continue;
    const [pathPart, hash] = raw.split("#") as [string, string | undefined];
    const path = (pathPart || page).split("?")[0]!;
    if (!exists(path)) {
      problems.push(`${page}: broken link ${raw}`);
      continue;
    }
    if (hash) {
      const set = ids.get(path);
      if (set && !set.has(decodeURIComponent(hash))) problems.push(`${page}: missing anchor ${raw}`);
    }
  }
  shareCard(page, html);
  const canonical = html.match(/<link rel="canonical" href="([^"]+)"/)?.[1];
  if (page === "/404.html") {
    if (canonical || !html.includes('<meta name="robots" content="noindex">')) problems.push(`${page}: should be noindex, with no canonical address`);
  } else if (canonical !== `https://rch-tool.com${page}`) problems.push(`${page}: canonical address is ${canonical ?? "missing"}`);
  if (!/<h1[\s>]/.test(html)) problems.push(`${page}: no h1`);
}

if (!existsSync(join(out, "pagefind/pagefind.js"))) problems.push("search index missing (pagefind did not run)");
if (!readdirSync(join(out, "assets")).some((f) => f.endsWith(".wasm"))) problems.push("classifier engine missing from assets");

if (problems.length) {
  console.error(`check: ${problems.length} problem(s)\n  ${problems.join("\n  ")}`);
  process.exit(1);
}
console.log(`check: ${pages.size} pages, every link, anchor, asset and share card resolves.`);
