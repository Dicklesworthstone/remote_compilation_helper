# rch-tool.com

The website for RCH: a home page that explains what RCH does with interactive figures, and a docs reader built from the Markdown in this repository (`README.md`, `docs/QUICKSTART.md`, `docs/TROUBLESHOOTING.md` and the guides in `docs/guides/`).

Every number the site states about RCH is read from the source when the site is built (`src/facts.ts`): the classifier's command kinds and deny list, the selection weights and cache curve, the transfer excludes, circuit-breaker and queue defaults, exit codes, the error catalog, the `rch init` steps and the benchmark file. If one of those changes shape, the build stops and says which. The classifier on the home page is `rch-common/src/patterns.rs` itself, compiled to WebAssembly by `engine/`.

## Build and preview

Run these in `site/` with Bun and the repository's Rust toolchain (plus the `wasm32-unknown-unknown` target and `wasm-bindgen` 0.2.128).

```sh
bun install --frozen-lockfile
bun run wasm        # engine/pkg/: RCH's code as WebAssembly (classifier, hook, catalog, rabs, storm)
bun run dev         # build, then preview at http://127.0.0.1:8787
```

`bun run build` writes the static site to `out/`, indexes the docs with Pagefind, and checks every internal link, anchor, asset and share card.

## Tests

- `bun run test` type-checks and runs the unit tests: the selection score against rchd's formula, the transfer rules against `default_excludes()`, the hero's queueing sketch, the real classifier's rewrites, the docs' link resolution, and each engine package's answers (`src/engine.test.ts`).
- `bun run smoke` drives a running preview in Chrome: every figure mounts, each control changes what its label says, search opens and closes, nothing overflows on a phone, share cards are 1200 × 630 and 1200 × 600, and unknown paths return 404. Pass a URL to check a deployment.

## Share cards

`media/share/` holds two cards for the home page and every docs page: `{id}.jpg` at 1200 × 630 for Open Graph and `{id}-x.jpg` at 1200 × 600 for X. The designs are in `src/cards.ts`: one frame, and art for each page drawn from the same facts and classifier as the site (the init steps, the error catalog, the circuit breaker's settings, real rewrites). `bun run stills` photographs them in Chrome from a local build, after `bun run build`; the home card's art is the running hero figure. It stops if a card's art doesn't fit, and the build's check stops if a card is missing or the wrong size.

## Publish

`bun run deploy` rebuilds the engine and the site and publishes `out/` to the Cloudflare Worker in `wrangler.jsonc`, which serves rch-tool.com and redirects www to it.

## Layout

| Path | Holds |
| --- | --- |
| `src/facts.ts` | Everything read from the repository at build time |
| `src/home.ts`, `src/chapters.ts` | The home page |
| `src/figures/` | One module per interactive figure, with its model exported for the tests |
| `src/data/` | The worked examples: the round trip, the failure scenarios, captured CLI output |
| `src/docs.ts` | The docs reader |
| `src/cards.ts`, `src/stills.ts` | The share cards, and the script that photographs them |
| `engine/` | RCH's own code compiled to WebAssembly, one package per Cargo feature: the classifier, the hook's reply, the error catalog, the RABS planner and key, the storm simulation |
| `static/` | Stylesheets, the shared script and the icon |
