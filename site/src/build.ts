import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { brotliCompressSync, constants as zlib } from "node:zlib";
import * as F from "./facts";
import type { Answer } from "./figures/classifier";
import type { Shell } from "./layout";
// The rest load engine/pkg/, which facts.ts has just checked is built: a static import of a package that isn't there
// would stop Bun before facts.ts could say to run `bun run wasm`.
const { classify, initSync } = await import("../engine/pkg/classifier.js");
const { cards } = await import("./cards");
const { FIRST_COMMAND } = await import("./chapters");
const { DOCS, library, missing, page, render: renderDoc } = await import("./docs");
const { render: renderClassifier } = await import("./figures/classifier");
const { home, homeNav } = await import("./home");
const { origin, shell } = await import("./layout");

const root = resolve(import.meta.dir, "..");
const out = join(root, "out");
// Pagefind leaves content-addressed shards from earlier runs in its output directory.
if (existsSync(out)) rmSync(out, { recursive: true, force: true });

function emit(path: string, data: string | Uint8Array) {
  const dest = join(out, path);
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, data);
}
// The first ten hex digits of the SHA-256, which worker.js can check before it lets browsers keep a `?v=` file a year.
const hash = (data: string | Uint8Array) => new Bun.CryptoHasher("sha256").update(data).digest("hex").slice(0, 10);

/* ---------- Fonts ---------- */
// Kept a year like every `?v=` file, so their addresses carry their content hash too: in site.css and in each page's
// preloads, which must name the same address for the preloaded file to be the one the stylesheet uses.
const fonts = new Map<string, Uint8Array>();
const licenses = new Map<string, Uint8Array>();
for (const [font, pkg, file] of [
  ["inter-latin", "inter", "inter-latin-opsz-normal"],
  ["mono-latin", "jetbrains-mono", "jetbrains-mono-latin-wght-normal"],
] as const) {
  const asset = (path: string) => new URL(import.meta.resolve(`@fontsource-variable/${pkg}/${path}`));
  fonts.set(`/fonts/${font}.woff2`, readFileSync(asset(`files/${file}.woff2`)));
  licenses.set(`/fonts/${pkg}-license.txt`, readFileSync(asset("LICENSE")));
}
/** Every font address in a stylesheet or page, with its content hash. */
function versionFonts(text: string) {
  return text.replace(/\/fonts\/[\w-]+\.woff2(?=[)"'])/g, (path) => {
    const bytes = fonts.get(path);
    if (!bytes) throw new Error(`build: ${path} is not a font the build ships`);
    return `${path}?v=${hash(bytes)}`;
  });
}
/** A static file as the site serves it: stylesheets name the fonts by their versioned addresses. */
const served = (file: string) => {
  const data = readFileSync(join(root, "static", file));
  return file.endsWith(".css") ? versionFonts(data.toString("utf8")) : data;
};

const versions = new Map<string, string>();
/** A static file's address, with its content hash so that a deploy never mixes two versions. */
function asset(file: string) {
  if (!versions.has(file)) versions.set(file, `${file}?v=${hash(served(file))}`);
  return versions.get(file)!;
}

/* ---------- The classifier engine ---------- */
const wasm = readFileSync(join(F.engine.dir, "classifier_bg.wasm"));
const wasmPath = `/assets/classifier-${hash(wasm)}.wasm`;
emit(wasmPath, wasm);
initSync({ module: wasm });
const first = renderClassifier(FIRST_COMMAND, JSON.parse(classify(FIRST_COMMAND)) as Answer, F.confidenceThreshold);
// The round trip quotes the confidence the real classifier gives its example command.
const ask = (cmd: string) => JSON.parse(classify(cmd)) as Answer;
const testConfidence = ask("cargo test -p api").hook.confidence;
/** The engine's other packages, content-hashed the same way; a figure loads one from `facts.engine.packages[name].wasm`. */
const enginePackages = Object.fromEntries(
  F.ENGINE_PACKAGES.map((name) => {
    const bytes = readFileSync(F.enginePackages[name].wasm);
    const path = `/assets/${name}-${hash(bytes)}.wasm`;
    emit(path, bytes);
    return [name, { ...F.clientFacts.engine.packages[name], wasm: path }];
  }),
);

/* ---------- Scripts ---------- */
const bundle = await Bun.build({
  entrypoints: [join(root, "src/client/home.ts")],
  target: "browser",
  format: "esm",
  splitting: true,
  minify: true,
  naming: { entry: "[name]-[hash].[ext]", chunk: "[name]-[hash].[ext]", asset: "[name]-[hash].[ext]" },
});
if (!bundle.success) throw new AggregateError(bundle.logs, "The figures did not bundle");
let client = "";
for (const file of bundle.outputs) {
  const path = `/assets/${file.path.replace(/^\.?\//, "")}`;
  if (file.kind === "entry-point") client = path;
  emit(path, new Uint8Array(await file.arrayBuffer()));
}

/* ---------- Pages ---------- */
/**
 * A page's share cards: 1200 × 630 for Open Graph and 1200 × 600 for X, made by `bun run stills cards`. A page always
 * names its own; one not photographed yet is listed at the end, and the build's check stops on it (stills needs this
 * build's out/ to photograph from, so this step still writes the site).
 */
const cardAlt = new Map(cards(ask).map((k) => [k.id, k.alt]));
const unshot = new Set<string>();
function share(id: string): Shell["share"] {
  const alt = cardAlt.get(id);
  if (!alt) throw new Error(`build: cards.ts has no share card for "${id}"`);
  const file = (name: string) => {
    const path = `/media/share/${name}.jpg`;
    const disk = join(root, path);
    if (existsSync(disk)) return `${path}?v=${hash(readFileSync(disk))}`;
    unshot.add(path);
    return path;
  };
  return { src: file(id), wide: file(`${id}-x`), alt };
}
const render = (o: Shell) => versionFonts(shell(o));
const pageOut = (o: Omit<Shell, "version">) => emit(`${o.path}index.html`, render({ ...o, version: asset }));
const js = `<script>document.documentElement.classList.add("js")</script>`;

const factsJson = JSON.stringify({ ...F.clientFacts, engine: { ...F.clientFacts.engine, wasm: wasmPath, packages: enginePackages } });
pageOut({
  path: "/",
  share: share("home"),
  title: "RCH · Move agent builds off your machine",
  body: home(first, factsJson, testConfidence, ask),
  nav: homeNav,
  head: `${js}<link rel="stylesheet" href="${asset("/home.css")}"><link rel="modulepreload" href="${client}"><script type="module" src="${client}" onerror="document.documentElement.classList.remove('js')"></script>`,
});

pageOut({
  path: "/docs/",
  share: share("docs"),
  title: "Docs",
  description: "Set up RCH workers, SSH and configuration, keep the fleet healthy, look up every command, and see how the RABS cache verifies results before it serves them.",
  body: library(),
  head: js,
  solid: true,
});
let words = 0;
for (const doc of DOCS) {
  const r = renderDoc(doc);
  words += r.html.replace(/<[^>]+>/g, " ").split(/\s+/).filter(Boolean).length;
  pageOut({
    path: `/docs/${doc.slug}/`,
    share: share(`docs-${doc.slug}`),
    title: doc.title,
    description: `${doc.blurb} From ${doc.file} in the RCH repository.`,
    body: page(r),
    head: js,
    solid: true,
  });
}
emit("404.html", render({ path: "/404/", share: share("home"), title: "Page not found", body: missing, head: js, solid: true, version: asset }));
if (unshot.size) console.warn(`build: ${unshot.size} share card${unshot.size === 1 ? "" : "s"} not photographed yet (${[...unshot].join(", ")}); run \`bun run stills cards\`, then \`bun run build\``);

/* ---------- Files ---------- */
const staticDir = join(root, "static");
cpSync(staticDir, out, { recursive: true, filter: (src) => dirname(src) !== staticDir || !src.endsWith(".css") });
for (const file of readdirSync(staticDir)) if (file.endsWith(".css")) emit(file, served(`/${file}`));
// stills.ts's record of what each card showed (media/share/cards.json) is for check.ts, not the site.
if (existsSync(join(root, "media"))) cpSync(join(root, "media"), join(out, "media"), { recursive: true, filter: (src) => !src.endsWith(".json") });
for (const [path, bytes] of [...fonts, ...licenses]) emit(path, bytes);
emit(
  "sitemap.xml",
  `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${["/", "/docs/", ...DOCS.map((d) => `/docs/${d.slug}/`)]
    .map((p) => `<url><loc>${origin}${p}</loc></url>`)
    .join("")}</urlset>`,
);
emit("robots.txt", `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
// Read by hosts that take a headers file; everything under /assets/ has a hash in its name. Other files (the fonts
// among them) are kept a year only at a `?v=` address whose digest worker.js has checked.
emit("_headers", "/assets/*\n  Cache-Control: public, max-age=31536000, immutable\n");
// Brotli at its highest level, once here: Cloudflare compresses on the fly at a low level (the home page 46 KB and
// home.css 34 KB on the wire, against 36 KB and 24 KB this way). worker.js sends these to browsers that take br.
for (const file of readdirSync(out, { recursive: true, encoding: "utf8" }))
  if (/\.(html|css|js|wasm|svg)$/.test(file)) {
    const data = readFileSync(join(out, file));
    emit(`${file}.br`, brotliCompressSync(data, { params: { [zlib.BROTLI_PARAM_QUALITY]: 11, [zlib.BROTLI_PARAM_SIZE_HINT]: data.length } }));
  }
console.log(`Built rch-tool.com for RCH v${F.latest.version}: home, ${DOCS.length} docs pages (${words.toLocaleString("en-US")} words), engine ${F.engine.commit.slice(0, 8)}.`);
