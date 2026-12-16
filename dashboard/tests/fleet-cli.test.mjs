import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { snapshotPlaintext } from "../tools/scaling.mjs";
import { encrypt } from "../tools/snapshot.mjs";

const cli = fileURLToPath(new URL("../tools/fleet-llm.mjs", import.meta.url));

test("diagnose a worker from encrypted fleet history and distinguish read failures", async () => {
  const home = await mkdtemp(join(tmpdir(), "rch-fleet-cli-"));
  const passphrase = randomBytes(32).toString("base64url");
  const plaintext = snapshotPlaintext(10);
  const { workers, generated_at } = JSON.parse(plaintext);
  const target = workers[workers.length - 1];
  const envelope = await encrypt(plaintext, passphrase);
  const input = join(home, "fleet history.enc.json");
  await writeFile(input, JSON.stringify(envelope), { flag: "wx", mode: 0o600 });

  function run(args, secret = passphrase) {
    const result = spawnSync(process.execPath, [cli, "--in", input, ...args], {
      cwd: home,
      env: { HOME: home, RCH_DASH_PASSPHRASE: secret },
      encoding: "utf8",
      timeout: 15_000,
    });
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    assert.ok(!result.stderr.includes(secret) && !result.stdout.includes(secret));
    return result;
  }
  const diagnose = ["--view", "diagnose", "--target", target.id];
  const report = run([...diagnose, "--format", "json"]);
  assert.equal(report.status, 0, report.stderr);
  assert.equal(report.stderr, "");
  const data = JSON.parse(report.stdout);
  assert.equal(data.generated_at, generated_at);
  assert.deepEqual(data.target, { type: "worker", id: target.id });
  assert.equal(data.worker.id, target.id);
  assert.equal(data.worker.used, target.used_slots);
  assert.equal(data.worker.total, target.total_slots);
  assert.ok(!("workers" in data), "diagnose returned the complete inventory");

  const wrongKey = run(diagnose, randomBytes(32).toString("base64url"));
  assert.equal(wrongKey.status, 4, wrongKey.stderr);
  assert.equal(wrongKey.stdout, "");
  assert.match(wrongKey.stderr, /wrong passphrase/);

  const absent = run(["--view", "diagnose", "--target", "retired-builder"]);
  assert.equal(absent.status, 5, absent.stderr);
  assert.equal(absent.stdout, "");
  assert.match(absent.stderr, /unknown target "retired-builder"/);

  const retry = run(diagnose);
  assert.equal(retry.status, 0, retry.stderr);
  assert.ok(retry.stdout.includes("target:\n  type: worker\n  id: " + target.id + "\n"));

  await writeFile(input, JSON.stringify({ ...envelope, compression: "unavailable-codec" }));
  const skew = run(diagnose);
  assert.equal(skew.status, 3, skew.stderr);
  assert.equal(skew.stdout, "");
  assert.match(skew.stderr, /unsupported compression/);
});
