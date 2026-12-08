// Runs before the static assets: one canonical address (https, no www.), the right type for the engine's wasm, a
// year's caching for every file whose address carries its content hash, a validator for pages so an unchanged one
// comes back as a 304, and the build's brotli files for browsers that take them.
//
// Pages: Cloudflare currently re-encodes HTML after this Worker and drops its ETag (a zone feature that rewrites HTML
// on the way out, such as Email Obfuscation or Automatic HTTPS Rewrites), so a page reaches the browser compressed on
// the fly and with no validator. The page ETag, its 304s and the pages' brotli files below take effect only once that
// feature is off for the zone. Styles, scripts and wasm are not rewritten and get their brotli files today.
const sha256 = async (body) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", body)), (b) => b.toString(16).padStart(2, "0")).join("");
const SITE = "rch-tool.com";
const YEAR = "public, max-age=31536000, immutable";
// A year of https for this host alone: no includeSubDomains, no preload.
const HSTS = "max-age=31536000";

/** Whether an Accept-Encoding value admits br: listed, or covered by `*`, with a q-value above zero (`br;q=0` refuses it). */
function takesBrotli(accepts) {
  let br;
  let any;
  for (const part of accepts.split(",")) {
    const [coding, ...params] = part.split(";").map((s) => s.trim().toLowerCase());
    const q = params.find((p) => p.startsWith("q="));
    const weight = q === undefined ? 1 : Number(q.slice(2));
    if (coding === "br") br = weight;
    else if (coding === "*") any = weight;
  }
  return (br ?? any ?? 0) > 0;
}

/** The assets' response with headers this Worker can add to (a fetched response's are locked). */
const own = (response) =>
  new Response([204, 205, 304].includes(response.status) ? null : response.body, { status: response.status, statusText: response.statusText, headers: response.headers });

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    // One address: http and www. go to https://rch-tool.com in one hop; other hosts are served as asked. A local
    // `wrangler dev` hands this Worker its requests as https://rch-tool.com/… (wrangler.jsonc's dev.upstream_protocol;
    // over http, every local page would be redirected to the live site).
    if ((url.hostname === SITE || url.hostname === `www.${SITE}`) && (url.protocol === "http:" || url.hostname !== SITE)) {
      const secure = url.protocol === "https:";
      url.protocol = "https:";
      url.hostname = SITE;
      url.port = "";
      const headers = new Headers({ Location: url.href });
      if (secure) headers.set("Strict-Transport-Security", HSTS);
      return new Response(null, { status: 308, headers });
    }
    const response = await serve(request, env, url);
    if (url.protocol === "https:") response.headers.set("Strict-Transport-Security", HSTS);
    return response;
  },
};

async function serve(request, env, url) {
  const response = await env.ASSETS.fetch(request);
  const head = request.method === "HEAD";
  const readable = head || request.method === "GET";
  // A `?v=` address (site.css, home.css, site.js, the fonts, the hero's posters, share cards) carries the first ten hex
  // digits of its file's SHA-256 (build.ts), so browsers may keep it a year without asking again. An old address asked
  // for after a deploy gets the new file, so the year is only promised when the digest matches.
  const v = url.searchParams.get("v");
  const current = async (bytes) => (await sha256(bytes)).slice(0, 10) === v;
  // A browser revalidating a `?v=` file gets the assets' 304, whose max-age=0 would replace the year it was promised.
  if (response.status === 304 && v && readable) {
    const full = await env.ASSETS.fetch(url);
    if (full.status === 200 && (await current(await full.arrayBuffer()))) {
      const headers = new Headers(response.headers);
      headers.set("Cache-Control", YEAR);
      return new Response(null, { status: 304, headers });
    }
  }
  if (response.status !== 200 || !readable) return own(response);
  const file = url.pathname.endsWith("/") ? `${url.pathname}index.html` : url.pathname;
  const compressible = /\.(html|css|js|wasm|svg)$/.test(file);
  if (!v && !compressible) return own(response);
  const headers = new Headers(response.headers);
  // Streaming compilation needs application/wasm; the engine's name carries its content hash.
  if (url.pathname.endsWith(".wasm")) {
    headers.set("Content-Type", "application/wasm");
    headers.set("Cache-Control", YEAR);
  }
  // The file's bytes, read only to check a digest; a HEAD answer has no body, so the file is fetched for it.
  let read;
  const bytes = async () => (read ??= await (head ? await env.ASSETS.fetch(url) : response).arrayBuffer());
  if (v && (await current(await bytes()))) headers.set("Cache-Control", YEAR);
  // Pages are revalidated on every visit (max-age=0), but the assets give them no ETag, so each visit downloaded the
  // whole page again. With the digest as its ETag, an unchanged page is a 304.
  const page = (headers.get("Content-Type") ?? "").startsWith("text/html");
  if (page) headers.set("ETag", `"${(await sha256(await bytes())).slice(0, 32)}"`);
  let body = head ? null : (read ?? response.body);
  // build.ts compresses pages, styles, scripts and wasm with brotli at its highest level, a quarter smaller than what
  // Cloudflare compresses on the fly; a browser that takes br gets that file. Its ETag is weak, as Cloudflare's are.
  // Pagefind writes its files after that step, so they have no brotli copy to look for (and a missing one would be
  // answered with the 404 page). Cloudflare rewrites Accept-Encoding on the way to a Worker; what the browser sent is
  // in cf.clientAcceptEncoding.
  const accepts = request.cf?.clientAcceptEncoding ?? request.headers.get("Accept-Encoding") ?? "";
  const brotli = compressible && !url.pathname.startsWith("/pagefind/") && takesBrotli(accepts);
  const encoded = () => {
    headers.append("Vary", "Accept-Encoding");
    if (headers.get("ETag")) headers.set("ETag", `W/${headers.get("ETag").replace(/^W\//, "")}`);
  };
  // An unchanged page is a 304 before its brotli file is fetched, with the ETag and Vary its 200 would carry (the build
  // writes a .br for every page).
  const asked = (request.headers.get("If-None-Match") ?? "").split(",").map((t) => t.trim().replace(/^W\//, ""));
  if (page && (asked.includes("*") || asked.includes(headers.get("ETag")))) {
    for (const h of ["Content-Length", "Content-Encoding"]) headers.delete(h);
    if (brotli) encoded();
    return new Response(null, { status: 304, headers });
  }
  const br = brotli ? await env.ASSETS.fetch(new URL(`${file}.br`, url)) : null;
  if (br?.status === 200) {
    const length = br.headers.get("Content-Length");
    if (length) headers.set("Content-Length", length);
    else headers.delete("Content-Length");
    headers.set("Content-Encoding", "br");
    encoded();
    body = head ? null : br.body;
  }
  return new Response(body, { status: 200, headers, encodeBody: br?.status === 200 ? "manual" : "automatic" });
}
