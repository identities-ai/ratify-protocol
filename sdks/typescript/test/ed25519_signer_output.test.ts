// The signer-output rule (SPEC §8.1, SPEC-v2 §2.2): an RFC 8032 output the
// acceptance algorithm rejects, an identity nonce point, is never emitted.
// No key can practically be made to produce it, so the tests substitute it
// at the signing step.
import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { Point, signAsync, utils } from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";

import { generateHybridKeypair, signBoth, signChallenge } from "../src/crypto.js";
import { setEd25519SignForTesting, verifyEd25519Strict } from "../src/ed25519_strict.js";
import { v2ErrorClassOf } from "../src/errors_v2.js";
import { decodeDelegationCertV2, signDelegationCertV2 } from "../src/protocol_v2_wire.js";
import { corpusKeyPairs, load, unb64 } from "./v2/helpers.js";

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

afterEach(() => setEd25519SignForTesting(null));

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
  setEd25519SignForTesting(identityNonceSign);
  await assert.rejects(signBoth(new Uint8Array(8), privateKey), /acceptance algorithm/);
  await assert.rejects(signChallenge(new Uint8Array(32), 1_800_000_000, privateKey), /acceptance algorithm/);
});

test("v2 in-process signing fails closed with invalid_signature on an identity nonce point", async () => {
  const keys = await corpusKeyPairs();
  const o = load("objects.json").objects.find((x: { name: string }) => x.name === "delegation_root_to_intermediate");
  const cert = decodeDelegationCertV2(unb64(o.wire_b64));
  setEd25519SignForTesting(identityNonceSign);
  const err = await signDelegationCertV2(cert, keys.get("root")!).then(() => null, (e: unknown) => e);
  assert.ok(err, "signing returned an object");
  assert.equal(v2ErrorClassOf(err), "invalid_signature");
});
