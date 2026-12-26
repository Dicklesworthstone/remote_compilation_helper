# rch-tool.com

The website for RCH: a home page that explains what RCH does with interactive figures, and a docs reader built from the Markdown in this repository (`README.md`, `docs/QUICKSTART.md`, `docs/TROUBLESHOOTING.md` and the guides in `docs/guides/`).

Every number the site states about RCH is read from the source when the site is built (`src/facts.ts`): the classifier's command kinds and deny list, the selection weights and cache curve, the transfer excludes, circuit-breaker and queue defaults, exit codes, the error catalog, the `rch init` steps and the benchmark file. If one of those changes shape, the build stops and says which. The classifier on the home page is `rch-common/src/patterns.rs` itself, compiled to WebAssembly by `engine/`.

## Build and preview

Run these in `site/` with Bun and `wasm-bindgen` 0.2.128. With RCH installed, the engine build uses strict remote execution from the checkout. Select a worker with the repository's Rust toolchain and the `wasm32-unknown-unknown` target using `RCH_WORKER`. Without RCH the build uses local Cargo and installs the target if needed.

```sh
bun install --frozen-lockfile
bun run wasm        # engine/pkg/: RCH's code as WebAssembly (classifier, hook, catalog, rabs, storm)
bun run dev         # build, then preview at http://127.0.0.1:8787
```

`bun run wasm` pins one Git revision for all five packages. It refuses uncommitted RCH sources unless you set `ALLOW_DIRTY=1` for a local preview. Each package records its RCH source revision and SHA-256 digests of the engine code (`engine/src/`, `Cargo.toml`, `Cargo.lock`, `build.rs`), generated JavaScript and final WebAssembly.

`bun run build` checks those records before rendering. If the sources have moved or the JavaScript and WebAssembly come from different builds, run `bun run wasm` again. The build writes the static site to `out/`, indexes the docs with Pagefind, and checks every internal link, anchor, asset and share card.

Git tracks the share cards in `media/share/` and their design digests in `cards.json`. If the build reports stale cards, photograph the affected pages between builds. For example, a release and an error catalog change can affect the home and troubleshooting pages.

```sh
bun src/build.ts && bun run stills home docs-troubleshooting && bun run build
```

Use `bun run stills cards` for all pages. A bare `bun run stills` also re-shoots the hero's posters (`media/hero.webp`, `media/hero-tall.webp`, in git), which come out a little different on every run.

## Tests

- `bun run test` type-checks and runs the unit tests: the selection score against rchd's formula, the transfer rules against `default_excludes()`, the hero's queueing sketch, the real classifier's rewrites, the docs' link resolution, and each engine package's answers (`src/engine.test.ts`).
- The hook tests require both `rch` and `rch-hook` on PATH. They run the installed Unix frontends with isolated settings, compare the default replies with the browser and verify where a configured job or strict command needs installed policy. `cargo test -p rch-hook` compares the same demo code with the hook in this checkout.
- `bun run smoke` drives a running preview in Chrome: every figure mounts, each control changes what its label says, search opens and closes, nothing overflows on a phone, share cards are 1200 × 630 and 1200 × 600, and unknown paths return 404. Set `SMOKE_CHROME_CHANNEL=chromium` to use Playwright's Chromium. Pass a URL to check a deployment.

## Share cards

`media/share/` holds two cards for the home page and every docs page: `{id}.jpg` at 1200 × 630 for Open Graph and `{id}-x.jpg` at 1200 × 600 for X. The designs are in `src/cards.ts`: one frame, and art for each page drawn from the same facts and classifier as the site (the init steps, the error catalog, the circuit breaker's settings, real rewrites). `bun run stills cards` photographs them in Chrome from the site in `out/` (written by `bun src/build.ts`), and records the design each was photographed from in `media/share/cards.json`. It stops if a card's art doesn't fit; the build's check stops if a card is missing, the wrong size, or older than its design (`bun run stills <id>…` re-photographs just those). That record covers each card's markup and the cards' own CSS in `src/cards.ts`, not `static/site.css` or `static/home.css`, which the card page also loads for a few classes (`.box`, `.prompt`, `.route`, `.node`, the `.tk-*` code tokens and a few figure parts): after changing those rules, re-photograph the cards yourself with `bun run stills cards`. The same script makes the hero's posters (`bun run stills posters`).

## Publish

`bun run deploy` rebuilds the engine and the site, runs the tests and publishes `out/` to the Cloudflare Worker in `wrangler.jsonc`, which serves rch-tool.com. `worker.js` sends http and www.rch-tool.com to https://rch-tool.com with one 308 redirect and adds HSTS (a year, this host only) to https answers. `wrangler dev` serves `out/` locally through the same Worker: wrangler.jsonc's `dev.upstream_protocol` hands it local requests as https, so they are served rather than redirected to the live site.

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
