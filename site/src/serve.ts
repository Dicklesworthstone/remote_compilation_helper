/** A local preview of out/, with the 404 page and wasm type the Worker gives in production. */
import { existsSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

const out = resolve(import.meta.dir, "../out");
const port = Number(process.env.PORT ?? 8787);
Bun.serve({
  port,
  hostname: "127.0.0.1",
  fetch(req) {
    let path = join(out, decodeURIComponent(new URL(req.url).pathname));
    if (existsSync(path) && statSync(path).isDirectory()) path = join(path, "index.html");
    if (!existsSync(path)) return new Response(Bun.file(join(out, "404.html")), { status: 404, headers: { "content-type": "text/html" } });
    const headers: Record<string, string> = { "cache-control": "no-store" };
    if (path.endsWith(".wasm")) headers["content-type"] = "application/wasm";
    return new Response(Bun.file(path), { headers });
  },
});
console.log(`Preview at http://127.0.0.1:${port}/`);
