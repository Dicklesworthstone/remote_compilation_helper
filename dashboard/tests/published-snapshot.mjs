import assert from "node:assert/strict";
import { lstat, readFile, readdir } from "node:fs/promises";
import { test } from "node:test";
import { isSupportedCompression } from "../tools/envelope.mjs";
import { decryptEnvelope } from "../tools/fleet-llm.mjs";

function isBase64(value, bytes) {
  if (typeof value !== "string") return false;
  const decoded = Buffer.from(value, "base64");
  return decoded.toString("base64") === value && (bytes ? decoded.length === bytes : decoded.length > 16);
}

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
  const { kdf, cipher } = envelope;
  assert.ok(kdf?.name === "PBKDF2" && kdf.hash === "SHA-256" && kdf.iterations === 600_000 &&
    isBase64(kdf.salt, 16) && Object.keys(kdf).length === 4, "unexpected key derivation metadata");
  assert.ok(cipher?.name === "AES-GCM" && isBase64(cipher.iv, 12) && Object.keys(cipher).length === 2,
    "unexpected cipher metadata");
  assert.ok(isBase64(envelope.ciphertext), "invalid encrypted payload or authentication tag");
  const fields = new Set(["format", "cipher", "kdf", "compression", "ciphertext"]);
  assert.ok(Object.keys(envelope).every((key) => fields.has(key)), "unexpected public envelope fields");

  // --no-snapshot can reuse an older file after a passphrase change. Exercise
  // the shipped reader and keep any parse errors containing inventory private.
  const passphrase = process.env.RCH_DASH_PASSPHRASE;
  assert.ok(passphrase, "set RCH_DASH_PASSPHRASE to verify the staged snapshot");
  let snapshot;
  try {
    snapshot = await decryptEnvelope(envelope, passphrase);
  } catch {
    assert.fail("cannot decrypt and decode the staged snapshot with the deployment passphrase");
  }
  assert.ok(snapshot?.schema === "rch.dashboard.snapshot.v2" &&
    Array.isArray(snapshot.workers) && Array.isArray(snapshot.dispatchers), "unexpected fleet snapshot schema");
});
