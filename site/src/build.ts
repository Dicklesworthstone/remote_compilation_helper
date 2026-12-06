import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { classify, initSync } from "../engine/pkg/classifier.js";
import { cards, homeCard } from "./cards";
import { FIRST_COMMAND } from "./chapters";
import { DOCS, library, missing, page, render as renderDoc } from "./docs";
import * as F from "./facts";
import { render as renderClassifier, type Answer } from "./figures/classifier";
import { home, homeNav } from "./home";
import { origin, shell, type Shell } from "./layout";

const root = resolve(import.meta.dir, "..");
const out = join(root, "out");
// Pagefind leaves content-addressed shards from earlier runs in its output directory.
rmSync(out, { recursive: true, force: true });

function emit(path: string, data: string | Uint8Array) {
  const dest = join(out, path);
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, data);
}
const hash = (data: string | Uint8Array) => Bun.hash(data).toString(16).padStart(16, "0").slice(0, 10);
const versions = new Map<string, string>();
/** A static file's address, with its content hash so that a deploy never mixes two versions. */
function asset(file: string) {
  if (!versions.has(file)) versions.set(file, `${file}?v=${hash(readFileSync(join(root, "static", file)))}`);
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
/** A page's share cards: 1200 × 630 for Open Graph and 1200 × 600 for X, made by `bun run stills`. */
const cardAlt = new Map([homeCard, ...cards(ask)].map((k) => [k.id, k.alt]));
function share(id: string): Shell["share"] {
  const file = (name: string) => {
    const path = `/media/share/${name}.jpg`;
    const disk = join(root, path);
    return existsSync(disk) ? `${path}?v=${hash(readFileSync(disk))}` : undefined;
  };
  const src = file(id);
  if (!src) return id === "home" ? { src: "/media/share/home.jpg", alt: cardAlt.get("home")! } : share("home");
  return { src, wide: file(`${id}-x`), alt: cardAlt.get(id) ?? cardAlt.get("home")! };
}
const pageOut = (o: Omit<Shell, "version">) => emit(`${o.path}index.html`, shell({ ...o, version: asset }));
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
  description: "Set up RCH workers, SSH and configuration, keep the fleet healthy, look up every command, and see how the RABS cache verifies every hit.",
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
emit("404.html", shell({ path: "/404/", share: share("home"), title: "Page not found", body: missing, head: js, solid: true, version: asset }));

/* ---------- Files ---------- */
cpSync(join(root, "static"), out, { recursive: true });
if (existsSync(join(root, "media"))) cpSync(join(root, "media"), join(out, "media"), { recursive: true });
for (const [font, pkg, file] of [
  ["inter-latin", "inter", "inter-latin-opsz-normal"],
  ["mono-latin", "jetbrains-mono", "jetbrains-mono-latin-wght-normal"],
] as const) {
  const dir = join(root, "node_modules/@fontsource-variable", pkg);
  emit(`fonts/${font}.woff2`, readFileSync(join(dir, "files", `${file}.woff2`)));
  emit(`fonts/${pkg}-license.txt`, readFileSync(join(dir, "LICENSE")));
}
emit(
  "sitemap.xml",
  `<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${["/", "/docs/", ...DOCS.map((d) => `/docs/${d.slug}/`)]
    .map((p) => `<url><loc>${origin}${p}</loc></url>`)
    .join("")}</urlset>`,
);
emit("robots.txt", `User-agent: *\nAllow: /\nSitemap: ${origin}/sitemap.xml\n`);
// Read by hosts that take a headers file; everything under these paths has a hash in its name.
emit("_headers", "/assets/*\n  Cache-Control: public, max-age=31536000, immutable\n/fonts/*\n  Cache-Control: public, max-age=31536000, immutable\n");
console.log(`Built rch-tool.com for RCH v${F.latest.version}: home, ${DOCS.length} docs pages (${words.toLocaleString("en-US")} words), engine ${F.engine.commit.slice(0, 8)}.`);
