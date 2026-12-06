import { test } from "node:test";
import assert from "node:assert/strict";

import { generateHybridKeypair, signBoth, verifyBoth } from "../src/crypto.js";

test("strict hybrid verification accepts honest output and refuses invalid keys", async () => {
  const { publicKey, privateKey } = await generateHybridKeypair();
  const message = new TextEncoder().encode("strict acceptance");
  const signature = await signBoth(message, privateKey);

  assert.equal(await verifyBoth(message, signature, publicKey), null);
  assert.equal(await verifyBoth(message, signature, {
    ...publicKey, ed25519: new Uint8Array(32),
  }), "Ed25519 signature invalid");
  assert.equal(await verifyBoth(new Uint8Array([1]), signature, publicKey), "Ed25519 signature invalid");
  const ml = signature.ml_dsa_65.slice();
  ml[0] = ml[0]! ^ 1;
  assert.equal(await verifyBoth(message, { ...signature, ml_dsa_65: ml }, publicKey), "ML-DSA-65 signature invalid");
});
