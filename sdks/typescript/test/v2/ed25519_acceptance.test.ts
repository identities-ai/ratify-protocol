// testvectors/v2/ed25519-acceptance.json: the typed statement verifier
// accepts exactly the cases marked valid (SPEC-v2 §2.2) and rejects the rest
// with invalid_signature.

import { test } from "node:test";
import assert from "node:assert/strict";

import { v2SigningMessage, verifyV2Statement } from "../../src/crypto_v2.js";
import { classOfAsync, eqBytes, load, pubOf, unb64 } from "./helpers.js";

const f = load("ed25519-acceptance.json");

test("ed25519-acceptance.json: every case", async () => {
  assert.ok(f.cases.length > 0);
  for (const c of f.cases) {
    const signable = unb64(c.signable_b64);
    assert.ok(eqBytes(v2SigningMessage(c.object_type_code, signable), unb64(c.message_b64)), `${c.name}: M`);
    const sig = { ed25519: unb64(c.signature.ed25519), ml_dsa_65: unb64(c.signature.ml_dsa_65) };
    const got = await classOfAsync(() => verifyV2Statement(c.object_type_code, signable, sig, pubOf(c.public_key)));
    assert.equal(got, c.valid ? "" : c.expected_error_class, c.name);
  }
});
