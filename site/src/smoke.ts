/**
 * Drives a running site in Chrome: every figure mounts, each control changes what its label says, search works and
 * closes on Escape, nothing overflows on a phone, share cards are the size they claim, and unknown paths are 404s.
 *
 *   bun run serve & bun run smoke                  # the local preview
 *   bun run smoke https://rch-tool.com             # a deployment
 */
import assert from "node:assert/strict";
import { chromium, type Page } from "playwright-core";

const base = new URL(process.argv[2] ?? "http://127.0.0.1:8787").origin;
// SMOKE_CHROME_ARGS, a JSON array, passes flags through: for example a host-resolver rule, to test a deployment
// before local DNS has caught up: '["--host-resolver-rules=MAP rch-tool.com 104.21.41.176"]'.
const browser = await chromium.launch({ channel: process.env.SMOKE_CHROME_CHANNEL ?? "chrome", headless: true, args: JSON.parse(process.env.SMOKE_CHROME_ARGS ?? "[]") as string[] });
const errors: string[] = [];
const watch = (page: Page) => {
  page.on("pageerror", (e) => errors.push(`${page.url()}: ${e.message}`));
  page.on("response", (r) => {
    if (r.status() >= 400 && !r.url().includes("/no-such-page")) errors.push(`${r.status()} ${r.url()}`);
  });
  return page;
};
const into = (page: Page, sel: string) => page.evaluate((s) => document.querySelector(s)!.scrollIntoView({ block: "center", behavior: "instant" }), sel);
const pct = async (page: Page) => Number((await page.locator("#fig-storm [data-n=cpu]").innerText()).replace("%", ""));

try {
  const page = watch(await browser.newPage({ baseURL: base, viewport: { width: 1440, height: 900 } }));
  await page.goto("/");

  /* The hero: local demand jumps without RCH and falls with it. */
  await page.locator("#fig-storm[data-ready]").waitFor({ timeout: 20_000 });
  await page.getByRole("button", { name: "Without RCH" }).click();
  await page.waitForTimeout(3500);
  const without = await pct(page);
  await page.getByRole("button", { name: "With RCH" }).click();
  await page.waitForTimeout(300);
  const withRch = await pct(page);
  assert(without > 100 && withRch < 30, `local demand ${without}% without RCH, ${withRch}% with`);
  assert.equal(await page.getByRole("slider", { name: "Agents building" }).getAttribute("aria-valuetext"), "10 agents");

  /* Every figure mounts. */
  for (const id of await page.locator("[data-fig]").evaluateAll((all) => all.map((e) => e.id))) {
    await into(page, `#${id}`);
    await page.locator(`#${id}[data-ready]`).waitFor({ timeout: 20_000 }).catch(() => {
      throw Error(`${id} did not mount`);
    });
  }

  /* The classifier runs the real engine. */
  await into(page, "#fig-classifier");
  const input = page.locator("#fig-classifier input");
  await input.fill("git status");
  await page.waitForTimeout(200);
  assert.match(await page.locator("#fig-classifier .verdict").innerText(), /Runs locally/);
  await input.fill("RCH_REQUIRE_REMOTE=1 cargo build | custom-consumer");
  await page.locator("#fig-classifier .verdict", { hasText: "Strict policy needs the installed hook" }).waitFor();
  assert.equal(await page.locator("#fig-classifier .ran code").count(), 0, "strict commands cannot be shown as an unconditional local run");
  await page.locator('#fig-classifier [data-cmd="cd crates/api && cargo clippy -- -D warnings"]').click();
  assert.equal(await page.locator("#fig-classifier .ran code").innerText(), "cd crates/api && rch exec -- cargo clippy -- -D warnings");
  assert.match(await page.locator("#fig-classifier .timing").innerText(), /Decided in [\d.]+ µs/);

  /* The storm simulator: a queue too short trips the fallback check, by name, with storm_control's own numbers. */
  await into(page, "#fig-storm-run");
  await page.locator('#fig-storm-run [data-preset="queue"]').click();
  assert.match(await page.locator("#fig-storm-run .ss-checks .fail").innerText(), /no_unbounded_local_fallback_storm[\s\S]*44\/60 fell back/);
  await page.getByRole("slider", { name: "Queue limit" }).fill("64");
  await page.waitForTimeout(200);
  assert.equal(await page.locator("#fig-storm-run .ss-checks .fail").count(), 0, "a 64-deep queue passes every check");

  /* The exchange: nothing for git status; a build's reply keeps the agent's timeout. */
  await into(page, "#fig-exchange");
  await page.locator('#fig-exchange [data-preset="git"]').click();
  assert.match(await page.locator("#fig-exchange .xh-out").innerText(), /Nothing\./);
  await page.locator('#fig-exchange [data-preset="test"]').click();
  assert.match(await page.locator("#fig-exchange .xh-raw code").innerText(), /"command":"rch exec -- cargo test -p api".*"timeout":600000/);
  assert.equal(await page.locator("#fig-exchange .xh-word").innerText(), "Rewritten for rch exec");
  await page.locator('#fig-exchange [data-preset="tail"]').click();
  assert.equal(await page.locator("#fig-exchange .xh-chip.ask").innerText(), "no permissionDecision");

  /* Selection: a cold cache hands the build to atlas; a full bolt is excluded. */
  await into(page, "#fig-selection");
  assert.match(await page.locator("#fig-selection [data-said]").innerText(), /^bolt gets the build/);
  await page.getByRole("slider", { name: "bolt last built here" }).fill("100");
  assert.match(await page.locator("#fig-selection [data-said]").innerText(), /^atlas gets the build/);
  await page.getByRole("slider", { name: "bolt’s busy slots" }).fill("30");
  assert.match(await page.locator('#fig-selection [data-worker="bolt"]').innerText(), /available slots 2 < 4/);

  /* Disk admission uses a per-build growth estimate independently of slot capacity. */
  const budget = page.locator("#fig-disk-budget");
  await budget.locator("summary").click();
  await budget.locator('[name="estimate"]').fill("16");
  await budget.locator('[name="floor"]').fill("10");
  assert.match(await budget.locator("output").innerText(), /20 GiB growth .* 30 GiB free/);
  await budget.locator('[name="minimum"]').fill("24");
  await budget.locator('[name="cap"]').fill("12");
  assert.match(await budget.locator("output").innerText(), /24 GiB requested .* 12 GiB capped.* 22 GiB free/);
  await budget.locator('[name="cap"]').fill("0");
  assert.equal(await budget.locator("input:invalid").count(), 1);
  assert.doesNotMatch(await budget.locator("output").innerText(), /GiB free/);
  await budget.locator('[name="cap"]').fill("");
  assert.match(await budget.locator("output").innerText(), /34 GiB free/);
  await budget.locator("summary").click();

  /* The round trip steps forward to the exit code. */
  await into(page, "#fig-trip");
  assert(await page.locator("#fig-trip [data-prev]").isDisabled(), "Back is disabled on the first step");
  for (let i = 0; i < 5; i++) await page.locator("#fig-trip [data-next]").click();
  assert.equal(await page.locator("#fig-trip [data-at]").innerText(), "6 of 6");
  assert(await page.locator("#step-exit").isVisible());
  assert.equal(await page.locator("#fig-trip [data-next]").innerText(), "Start over");

  /* The file tree explains a key. */
  await into(page, "#fig-transfer");
  await page.locator('#fig-transfer [data-path="deploy.pem"]').click();
  assert.match(await page.locator("#fig-transfer [data-detail]").innerText(), /Never sent[\s\S]*\*\.pem/);

  /* Fail-open: a full fleet in strict mode is a retryable refusal; a desktop shows both modes side by side. */
  await into(page, "#fig-failopen");
  await page.locator('#fig-failopen [data-scenario="busy"]').click();
  assert(await page.locator('#fig-failopen [data-case="busy"] .side.normal').isVisible(), "the default answer shows beside strict");
  const busy = await page.locator('#fig-failopen [data-case="busy"] .side.strict').innerText();
  assert.match(busy, /Refused[\s\S]*queue_timeout[\s\S]*retryable[\s\S]*103/);

  /* The error catalog: a word finds its codes, Enter shows the first, and JSON is the --json envelope. */
  await into(page, "#fig-catalog");
  await page.locator("#fig-catalog [data-search]").fill("headroom");
  assert.equal(await page.locator("#fig-catalog [role=option]").first().getAttribute("data-code"), "RCH-E216");
  await page.keyboard.press("Enter");
  assert.equal(await page.locator("#fig-catalog .ec-code").innerText(), "RCH-E216");
  await page.locator('#fig-catalog [data-seg="ec-mode"] button[data-v="json"]').click();
  assert.match(await page.locator("#fig-catalog .ec-out").innerText(), /"command": "error\.explain"[\s\S]*"name": "WorkerDiskHeadroomInsufficient"/);
  await page.locator('#fig-catalog [data-preset="RCH-I010"]').click();
  assert.equal(await page.locator('#fig-catalog .ec-c[aria-current="true"]').getAttribute("data-code"), "RCH-I010");

  /* Captured output: arrow keys move between tabs; the drawing names every worker's reason code. */
  await into(page, "#fig-agents");
  assert.match(await page.locator("#cap-diagnose .dt-inv").innerText(), /disk_headroom_insufficient[\s\S]*25 of 50 GiB free/);
  await page.locator("#fig-agents [role=tab]").first().focus();
  await page.keyboard.press("ArrowRight");
  assert.equal(await page.locator("#fig-agents [role=tab][aria-selected=true]").innerText(), "rch capabilities --json");

  /* Search: "/" opens it, results arrive, Escape closes it with text still in the box. */
  await page.keyboard.press("Escape");
  await page.locator("body").click({ position: { x: 5, y: 300 } });
  await page.keyboard.press("/");
  await page.locator("dialog.palette input").fill("circuit breaker");
  await page.locator("dialog.palette .hit").first().waitFor({ timeout: 10_000 });
  assert.doesNotMatch(await page.locator("dialog.palette .hit strong").first().innerText(), /#$/);
  await page.keyboard.press("Escape");
  assert.equal(await page.locator("dialog.palette").evaluate((d) => (d as HTMLDialogElement).open), false);

  /* A phone: nothing spills sideways, and fail-open switches between the modes one at a time. */
  const phone = watch(await browser.newPage({ baseURL: base, viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true }));
  await phone.goto("/");
  await into(phone, "#fig-failopen");
  await phone.locator("#fig-failopen[data-ready]").waitFor({ timeout: 20_000 });
  await phone.locator('#fig-failopen [data-scenario="busy"]').click();
  assert(!(await phone.locator('#fig-failopen [data-case="busy"] .side.strict').isVisible()), "a phone starts on the default mode");
  await phone.locator("#fig-failopen").getByRole("button", { name: "Strict", exact: true }).click();
  assert.match(await phone.locator('#fig-failopen [data-case="busy"] .side.strict').innerText(), /queue_timeout[\s\S]*103/);
  await phone.setViewportSize({ width: 320, height: 640 });
  await into(phone, "#fig-disk-budget");
  const narrow = phone.locator("#fig-disk-budget[data-ready]");
  await narrow.locator("summary").click();
  const cap = narrow.locator('[name="cap"]');
  await cap.fill("4294967295");
  assert(await cap.evaluate((el) => el.scrollWidth <= el.clientWidth + 1), "the maximum worker cap fits on a narrow phone");
  assert(await narrow.evaluate((el) => el.scrollWidth <= el.clientWidth), "the disk calculator fits on a narrow phone");
  await phone.setViewportSize({ width: 390, height: 844 });
  for (const path of ["/", "/docs/", "/docs/config/", "/docs/reference/"]) {
    await phone.goto(path);
    const spill = await phone.evaluate(() => document.documentElement.scrollWidth - innerWidth);
    assert.equal(spill, 0, `${path} overflows by ${spill}px on a phone`);
  }

  /* Share cards and the 404. */
  for (const path of ["/", "/docs/", "/docs/ssh/"]) {
    await page.goto(path);
    for (const [sel, h] of [
      ['meta[property="og:image"]', 630],
      ['meta[name="twitter:image"]', 600],
    ] as const) {
      const src = await page.locator(sel).getAttribute("content");
      const here = new URL(new URL(src!).pathname + new URL(src!).search, base).href;
      // Fetched by the page, through the browser's own network stack. Crawlers skip an image served as anything else.
      const [status, type] = await page.evaluate(async (u) => {
        const r = await fetch(u);
        return [r.status, r.headers.get("content-type") ?? ""] as const;
      }, here);
      assert.equal(status, 200, `${path}: share card ${src}`);
      assert.match(type, /^image\/jpeg\b/, `${path}: share card ${src} is served as ${type || "no type"}`);
      const dims = await page.evaluate(async (u) => {
        const i = new Image();
        i.src = u;
        await i.decode();
        return [i.naturalWidth, i.naturalHeight];
      }, here);
      assert.deepEqual(dims, [1200, h], `${path}: ${sel} is ${dims.join("×")}`);
    }
  }
  const missing = await page.goto("/no-such-page/");
  assert.equal(missing?.status(), 404);
  assert.equal(await page.locator('meta[name="robots"]').getAttribute("content"), "noindex", "the 404 page should not be indexed");

  assert.deepEqual(errors, [], "errors while browsing");
  console.log(`smoke: ${base} passes.`);
} finally {
  await browser.close();
}
