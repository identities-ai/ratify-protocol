// The signer-output rule (SPEC §8.1): an RFC 8032 output the
// acceptance algorithm rejects, an identity nonce point, is never emitted.
// No key can practically be made to produce it, so the tests substitute it
// at the signing step.
import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { Point, signAsync, utils, verifyAsync } from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";

import { generateHybridKeypair, issueKeyRotationStatement, signBoth, signChallenge } from "../src/crypto.js";
import type { KeyRotationStatement } from "../src/types.js";
import { setEd25519OutputForTesting, verifyEd25519Strict } from "../src/ed25519_strict.js";

const L = 2n ** 252n + 27742317777372353535851937790883648493n;
// The canonical encoding of the identity point (x = 0, y = 1).
const IDENTITY = new Uint8Array(32);
IDENTITY[0] = 1;

function le(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]!);
  return n;
}

function le32(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++, n >>= 8n) out[i] = Number(n & 0xffn);
  return out;
}

// R is the identity and S = k*a: the cofactorless equation holds.
async function identityNonceSign(msg: Uint8Array, seed: Uint8Array): Promise<Uint8Array> {
  const { scalar, pointBytes } = await utils.getExtendedPublicKeyAsync(seed);
  const k = le(sha512(new Uint8Array([...IDENTITY, ...pointBytes, ...msg]))) % L;
  return new Uint8Array([...IDENTITY, ...le32((k * scalar) % L)]);
}

afterEach(() => setEd25519OutputForTesting(null));

test("the identity-nonce output satisfies the cofactorless equation and fails the acceptance algorithm", async () => {
  const seed = new Uint8Array(32).fill(0xa1);
  const msg = new TextEncoder().encode("identity nonce");
  const sig = await identityNonceSign(msg, seed);
  const { point, pointBytes: pub } = await utils.getExtendedPublicKeyAsync(seed);
  // [S]B = R + [k]A with R the identity.
  const k = le(sha512(new Uint8Array([...IDENTITY, ...pub, ...msg]))) % L;
  assert.ok(Point.BASE.multiply(le(sig.subarray(32))).equals(point.multiply(k)));
  assert.equal(await verifyEd25519Strict(sig, msg, pub), false);
  assert.equal(await verifyEd25519Strict(await signAsync(msg, seed), msg, pub), true);
});

test("v1 signing fails closed on an identity nonce point", async () => {
  const { privateKey } = await generateHybridKeypair();
  setEd25519OutputForTesting((msg) => identityNonceSign(msg, privateKey.ed25519));
  await assert.rejects(signBoth(new Uint8Array(8), privateKey), /Ed25519 signing output invalid/);
  await assert.rejects(signChallenge(new Uint8Array(32), 1_800_000_000, privateKey), /Ed25519 signing output invalid/);
});

test("v1 key rotation leaves the statement unsigned when the new key's output is refused", async () => {
  // The old-key signature must not be written while the new-key signature is
  // refused: the caller never holds a half-signed statement.
  const oldKeys = await generateHybridKeypair();
  const newKeys = await generateHybridKeypair();
  const empty = { ed25519: new Uint8Array(0), ml_dsa_65: new Uint8Array(0) };
  const stmt: KeyRotationStatement = {
    version: 1,
    old_id: "old",
    old_pub_key: oldKeys.publicKey,
    new_id: "new",
    new_pub_key: newKeys.publicKey,
    rotated_at: 1_800_000_000,
    reason: "routine",
    signature_old: { ...empty },
    signature_new: { ...empty },
  };
  setEd25519OutputForTesting(async (msg, signature) =>
    (await verifyAsync(signature, msg, newKeys.publicKey.ed25519)) ? identityNonceSign(msg, newKeys.privateKey.ed25519) : signature,
  );
  await assert.rejects(issueKeyRotationStatement(stmt, oldKeys.privateKey, newKeys.privateKey), /Ed25519 signing output invalid/);
  assert.deepEqual(stmt.signature_old, empty);
  assert.deepEqual(stmt.signature_new, empty);
});
