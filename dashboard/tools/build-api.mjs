#!/usr/bin/env node
/**
 * Bundle `api/fleet.mjs` for Node/Vercel without requiring the gitignored
 * `public/data/fleet.enc.json` on clean checkouts.
 *
 * - When `public/data/fleet.enc.json` (or `RCH_DASH_BUNDLED_SNAPSHOT`) exists,
 *   that exact encrypted envelope is bundled into `.vercel-fn/index.mjs`.
 * - When it is absent on a clean checkout, an empty `{}` envelope is bundled
 *   instead so `npm run build:api` and `npm test` succeed out of the box (and
 *   `/api/fleet` still serves `?view=help` or live `RCH_DASH_DATA_URL`, while
 *   answering `500 no snapshot bundled with this deployment` for bundled reads).
 * - Production deploys (`scripts/deploy-vercel.sh`) pass `--require-snapshot`
 *   (or `RCH_DASH_REQUIRE_SNAPSHOT=1`) so bundling fails closed if no encrypted
 *   snapshot was generated.
 */

import { statSync } from "node:fs";
import { resolve } from "node:path";
import { build } from "esbuild";

const args = new Set(process.argv.slice(2));
const requireSnapshot =
  args.has("--require-snapshot") || process.env.RCH_DASH_REQUIRE_SNAPSHOT === "1";
const rawSnapshot = process.env.RCH_DASH_BUNDLED_SNAPSHOT?.trim() || "public/data/fleet.enc.json";
const snapshotPath = resolve(rawSnapshot);
let hasSnapshot = false;
try {
  hasSnapshot = statSync(snapshotPath).isFile();
} catch {
  hasSnapshot = false;
}

if (requireSnapshot && !hasSnapshot) {
  console.error(`build:api: required encrypted snapshot file missing at ${snapshotPath}`);
  process.exit(1);
}

const rawOutfile = process.env.API_BUNDLE?.trim() || ".vercel-fn/index.mjs";

await build({
  entryPoints: ["api/fleet.mjs"],
  bundle: true,
  platform: "node",
  format: "esm",
  target: "node20",
  loader: { ".json": "json" },
  outfile: resolve(rawOutfile),
  plugins: [
    {
      name: "optional-bundled-snapshot",
      setup(b) {
        b.onResolve({ filter: /public\/data\/fleet\.enc\.json$/ }, () => {
          if (hasSnapshot) return { path: snapshotPath };
          return { path: "virtual:empty-fleet-envelope", namespace: "rch-empty-envelope" };
        });
        b.onLoad({ filter: /.*/, namespace: "rch-empty-envelope" }, () => ({
          contents: "{}",
          loader: "json",
        }));
      },
    },
  ],
});
