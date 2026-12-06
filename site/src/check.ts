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
  for (const [tag, h] of [
    ['property="og:image"', 630],
    ['name="twitter:image"', 600],
  ] as const) {
    const url = html.match(new RegExp(`${tag} content="([^"]+)"`))?.[1];
    if (!url) {
      problems.push(`${page}: no ${tag}`);
      continue;
    }
    const path = new URL(url).pathname;
    if (!exists(path)) {
      problems.push(`${page}: share card missing (${path}); run \`bun run stills\``);
      continue;
    }
    const size = jpegSize(readFileSync(join(out, path)));
    if (size?.w !== 1200 || size.h !== h) problems.push(`${page}: ${tag} is ${size ? `${size.w}×${size.h}` : "not a JPEG"}, not 1200×${h}`);
  }
  if (!/property="og:image:alt" content="[^"]{20,}"/.test(html)) problems.push(`${page}: share card has no alt text`);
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
