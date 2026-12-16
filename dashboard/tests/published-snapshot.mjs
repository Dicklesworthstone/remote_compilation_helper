import assert from "node:assert/strict";
import { lstat, readFile, readdir } from "node:fs/promises";
import { test } from "node:test";
import { isSupportedCompression } from "../tools/envelope.mjs";

// Only run against a staged release. Never print the inventory, even when
// a broken collector has accidentally left it in plaintext.
test("the staged fleet payload matches the encrypted collector output", async () => {
  const directory = new URL("../dist/data/", import.meta.url);
  assert.ok((await lstat(directory)).isDirectory(), "dist/data must be a directory");
  const entries = await readdir(directory, { withFileTypes: true });
  assert.equal(entries.length, 1, "dist/data must contain only the encrypted snapshot");
  assert.ok(entries[0].isFile() && entries[0].name === "fleet.enc.json", "expected a regular fleet.enc.json");
  const staged = await readFile(new URL("fleet.enc.json", directory));
  const collected = await readFile(new URL("../public/data/fleet.enc.json", import.meta.url));
  assert.ok(staged.equals(collected), "staged snapshot differs from the collected bytes");

  let envelope;
  try {
    envelope = JSON.parse(staged.toString("utf8"));
  } catch {
    assert.fail("staged snapshot is invalid JSON");
  }
  assert.ok(envelope?.format === "rch.dashboard.enc.v1", "unknown snapshot format");
  assert.ok(isSupportedCompression(envelope.compression), "unreadable compression");
  assert.ok(envelope.kdf?.name === "PBKDF2" && envelope.cipher?.name === "AES-GCM", "missing encryption metadata");
  assert.ok(typeof envelope.ciphertext === "string" && Buffer.from(envelope.ciphertext, "base64").length > 16,
    "missing encrypted payload or authentication tag");
  const fields = new Set(["format", "cipher", "kdf", "compression", "ciphertext"]);
  assert.ok(Object.keys(envelope).every((key) => fields.has(key)), "unexpected public envelope fields");
});
