// Pins the Ed25519 verification policy of the v2 reference device
// acknowledgement check, which uses the library's ZIP-215 default, and
// confirms that Protocol v1 verifyBoth, which applies the SPEC section 8.2.1
// acceptance algorithm, rejects the same signatures.
//
// ZIP-215 accepts a non-canonical point encoding and, like RFC 8032, hashes
// R and A exactly as they appear in the signature and key. @noble/ed25519
// 2.3.0 decoded a non-canonical R, then failed to re-encode it and computed
// the challenge over empty input, so the holder of a key could build one
// signature that verified for every message (fixed in @noble/ed25519 3.0.1).
// These tests fail on that behaviour and fix the current one, so a later
// library change cannot move either silently. The Protocol v2 verifiers are
// strict (zip215: false, plus canonical prime-order checks) and never reach
// this case.
//
// For a normally generated (prime-order) public key, only the holder of the
// signing key can build these signatures. Verifiers that reject non-canonical
// encodings (Go, Python) reject all of them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { Point, utils } from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import { verifyBoth } from "../src/crypto.js";
import { concatBytes, uint64BE, utf8 } from "../src/json_v2.js";
import { verifyDeviceAcknowledgementTestOnly, type DeviceAcknowledgementTestOnly } from "../src/v2reference/device.js";

const L = Point.CURVE().n;

function leToBigInt(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]!);
  return n;
}

function bigIntTo32LE(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  return out;
}

// The identity point (x = 0, y = 1) encoded with y + p = 2^255 - 18 instead
// of 1. ZIP-215 decodes it; RFC 8032 decoding rejects it (y >= p).
const NONCANONICAL_IDENTITY = bigIntTo32LE((1n << 255n) - 18n);

// With R the identity, [S]B = R + [k]A holds for S = k * a, where a is the
// signer's secret scalar and k = SHA-512(hashed) mod L.
async function signWithNoncanonicalR(seed: Uint8Array, hashed: Uint8Array): Promise<Uint8Array> {
  const { scalar } = await utils.getExtendedPublicKeyAsync(seed);
  const k = leToBigInt(sha512(hashed)) % L;
  return concatBytes(NONCANONICAL_IDENTITY, bigIntTo32LE((k * scalar) % L));
}

const seed = new Uint8Array(32).fill(0x42);
const EMPTY = new Uint8Array(0);

test("v1 verifyBoth: non-canonical R is rejected", async () => {
  const edPub = (await utils.getExtendedPublicKeyAsync(seed)).pointBytes;
  const ml = ml_dsa65.keygen(new Uint8Array(32).fill(0x43));
  const pub = { ed25519: edPub, ml_dsa_65: ml.publicKey };
  const msg = utf8("ratify v1 ed25519 policy");
  const mlSig = ml_dsa65.sign(msg, ml.secretKey);

  const asEncoded = await signWithNoncanonicalR(seed, concatBytes(NONCANONICAL_IDENTITY, edPub, msg));
  assert.equal(await verifyBoth(msg, { ed25519: asEncoded, ml_dsa_65: mlSig }, pub), "Ed25519 signature invalid");

  const overEmpty = await signWithNoncanonicalR(seed, EMPTY);
  assert.equal(await verifyBoth(msg, { ed25519: overEmpty, ml_dsa_65: mlSig }, pub), "Ed25519 signature invalid");
});

test("v2 reference device acknowledgement: non-canonical R is hashed as encoded; a challenge over empty input is rejected", async () => {
  const edPub = (await utils.getExtendedPublicKeyAsync(seed)).pointBytes;
  const ack: DeviceAcknowledgementTestOnly = {
    logID: "device-log",
    sequence: 1,
    entryHash: new Uint8Array(48).fill(1),
    stateDigest: new Uint8Array(48).fill(2),
    timestamp: 1_800_000_000,
    signature: new Uint8Array(64),
  };
  // The acknowledgement message format of src/v2reference/device.ts.
  const lp = (b: Uint8Array) => concatBytes(uint64BE(b.length), b);
  const message = concatBytes(
    utf8("ratify-test-device-checkpoint-v2\0"), lp(utf8(ack.logID)), uint64BE(ack.sequence),
    lp(ack.entryHash), lp(ack.stateDigest), uint64BE(ack.timestamp),
  );

  ack.signature = await signWithNoncanonicalR(seed, concatBytes(NONCANONICAL_IDENTITY, edPub, message));
  await verifyDeviceAcknowledgementTestOnly(edPub, ack);

  ack.signature = await signWithNoncanonicalR(seed, EMPTY);
  await assert.rejects(verifyDeviceAcknowledgementTestOnly(edPub, ack), /does not verify/);
});
