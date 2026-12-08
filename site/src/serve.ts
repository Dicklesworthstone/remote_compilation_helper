/** A local preview of out/, with the 404 page and wasm type the Worker gives in production. */
import { existsSync, statSync } from "node:fs";
import { join, resolve, sep } from "node:path";

const out = resolve(import.meta.dir, "../out");
const port = Number(process.env.PORT ?? 8787);
/** The file in out/ an address names; undefined for a missing file, a malformed escape or a path that leaves out/. */
function local(pathname: string) {
  let path: string;
  try {
    path = resolve(out, `.${decodeURIComponent(pathname)}`);
  } catch {
    return undefined;
  }
  if (path !== out && !path.startsWith(out + sep)) return undefined;
  if (existsSync(path) && statSync(path).isDirectory()) path = join(path, "index.html");
  return existsSync(path) ? path : undefined;
}
Bun.serve({
  port,
  hostname: "127.0.0.1",
  fetch(req) {
    const path = local(new URL(req.url).pathname);
    if (!path) return new Response(Bun.file(join(out, "404.html")), { status: 404, headers: { "content-type": "text/html" } });
    const headers: Record<string, string> = { "cache-control": "no-store" };
    if (path.endsWith(".wasm")) headers["content-type"] = "application/wasm";
    return new Response(Bun.file(path), { headers });
  },
});
console.log(`Preview at http://127.0.0.1:${port}/`);
