// The Ed25519 acceptance algorithm shared by Protocol v1 (SPEC §8.2.1) and
// v2 (SPEC-v2 §2.2), and RFC 8032 signing with the signer-output check of
// SPEC §8.1 and SPEC-v2 §2.2.
import { Point, signAsync, verifyAsync } from "@noble/ed25519";

const ED25519_ORDER_LE = new Uint8Array([
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
  0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
]);

export function hasCanonicalNonIdentityPrimeOrder(encoded: Uint8Array): boolean {
  if (encoded.length !== 32) return false;
  try {
    const point = Point.fromBytes(encoded, false);
    return point.toBytes().every((byte, index) => byte === encoded[index]) && !point.is0() && point.isTorsionFree();
  } catch {
    return false;
  }
}

export function hasCanonicalScalar(encoded: Uint8Array): boolean {
  if (encoded.length !== ED25519_ORDER_LE.length) return false;
  for (let i = encoded.length - 1; i >= 0; i--) {
    const value = encoded[i]!;
    const orderByte = ED25519_ORDER_LE[i]!;
    if (value !== orderByte) return value < orderByte;
  }
  return false;
}

/**
 * The acceptance algorithm: canonical non-identity prime-order A and R,
 * canonical S, then the cofactorless equation (`zip215: false`).
 */
export async function verifyEd25519Strict(sig: Uint8Array, msg: Uint8Array, pub: Uint8Array): Promise<boolean> {
  if (pub.length !== 32 || sig.length !== 64) return false;
  if (!hasCanonicalNonIdentityPrimeOrder(pub) || !hasCanonicalNonIdentityPrimeOrder(sig.subarray(0, 32))) return false;
  if (!hasCanonicalScalar(sig.subarray(32))) return false;
  try {
    return await verifyAsync(sig, msg, pub, { zip215: false });
  } catch {
    return false;
  }
}

/**
 * @internal Test hook: replaces the RFC 8032 output before the signer checks
 * it, so tests can produce the one output the acceptance algorithm rejects
 * (an identity nonce point). It receives the message and the signature,
 * never key material. Never exported from a package entry point.
 */
let ed25519OutputForTesting: ((msg: Uint8Array, signature: Uint8Array) => Promise<Uint8Array>) | null = null;

/** @internal See ed25519OutputForTesting. Pass null to remove. */
export function setEd25519OutputForTesting(replace: ((msg: Uint8Array, signature: Uint8Array) => Promise<Uint8Array>) | null): void {
  ed25519OutputForTesting = replace;
}

/** RFC 8032 Ed25519 signing from a 32-byte seed. */
export async function rfc8032SignAsync(msg: Uint8Array, seed: Uint8Array): Promise<Uint8Array> {
  const signature = await signAsync(msg, seed);
  return ed25519OutputForTesting ? ed25519OutputForTesting(msg, signature) : signature;
}
