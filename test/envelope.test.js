import { test } from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { decode, encode, deriveWrappingKey, readLabels, unwrapRoot } from "../src/envelope.js";

test("passkey root envelope matches the independent HKDF/AES-GCM vector", async () => {
  const vector = JSON.parse(await readFile(new URL("../test-vectors/passkey-entry.json", import.meta.url)));
  const key = await deriveWrappingKey(decode(vector.prf), vector.did, vector.entry);
  assert.equal(encode(await unwrapRoot(vector, vector.entry, key)), vector.root);
  await assert.rejects(async () => unwrapRoot({ ...vector, rootKeyId: "rk_" + "00".repeat(16) }, vector.entry, key));
  const wrongKey = await deriveWrappingKey(decode(vector.prf), vector.did, { ...vector.entry, salt: vector.root });
  await assert.rejects(unwrapRoot(vector, vector.entry, wrongKey));
});

test("Website passphrase envelopes recover the root and matching Owner signer", async () => {
  const { phraseApproval } = await import("../src/phrase.js");
  const fixture = JSON.parse(await readFile(new URL("../test-vectors/website-passphrase.json", import.meta.url)));
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const { wrappingKey, proof } = await phraseApproval(fixture.did, fixture.entry, challenge,
    { requestPassphrase: () => fixture.input }, fixture.passphraseEnvelope);
  const key = await crypto.subtle.importKey("jwk", fixture.publicKey,
    { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  assert.ok(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key,
    decode(proof.signature), new TextEncoder().encode(proof.challengeHash)));
  const root = await unwrapRoot(fixture, fixture.entry, wrappingKey);
  assert.deepEqual(await readLabels({ ...fixture, entries: [fixture.entry] }, root), ["Fixture Owner"]);
});
