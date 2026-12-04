//! Ed25519 verification strictness at the public verify entry points.
//!
//! v1 `verify_both` uses RFC 8032 cofactorless verification (ed25519-dalek
//! `verify`). v2 `verify_delegation_v2` and `verify_v2_message` check the
//! encodings first (SPEC-v2: canonical, non-identity, prime-order A and R;
//! canonical S) and then call `verify_strict`.
//!
//! Every case keeps a valid ML-DSA-65 half and changes only the Ed25519 half,
//! so the Ed25519 verifier alone decides. The expected results pin each class
//! in both directions, so an Ed25519 or curve dependency change cannot alter
//! either verifier silently.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use ratify_protocol::v2::{verify_v2_message, V2ObjectType};
use ratify_protocol::{
    delegation_signature_message_v2, hybrid_keypair_from_seeds, sign_both, verify_both,
    verify_delegation_v2, HybridPublicKey, HybridSignature,
};
use sha2::{Digest, Sha512};

/// The group order L, little-endian.
const L: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

/// A point of order 8; its multiples are the whole 8-torsion subgroup.
const ORDER_EIGHT: &str = "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05";

/// y = p + 1: decodes to the identity but is not its canonical encoding.
const NON_CANONICAL_IDENTITY: [u8; 32] = {
    let mut b = [0xff; 32];
    b[0] = 0xee;
    b[31] = 0x7f;
    b
};

struct Fixture {
    signable: Vec<u8>,
    message: Vec<u8>,
    public: HybridPublicKey,
    ed_pk: [u8; 32],
    ed_sig: [u8; 64],
    ml_v1: Vec<u8>,
    ml_v2: Vec<u8>,
}

/// The honest case is the shared v2 delegation signature vector, produced by
/// the Go reference, so it does not depend on this SDK's Ed25519 signer.
fn fixture() -> Fixture {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testvectors/v2/delegation-signature.json"
    );
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let b64 = |x: &serde_json::Value| STANDARD.decode(x.as_str().unwrap()).unwrap();
    let signable = b64(&v["signable_bytes"]);
    let message = delegation_signature_message_v2(&signable);
    assert_eq!(message, b64(&v["message"]));
    let public = HybridPublicKey {
        ed25519: b64(&v["issuer_public_key"]["ed25519"]),
        ml_dsa_65: b64(&v["issuer_public_key"]["ml_dsa_65"]),
    };
    let ed_sig: [u8; 64] = b64(&v["signature"]["ed25519"]).try_into().unwrap();

    // This SDK derives the same key and the same Ed25519 signature bytes.
    let ed_seed: [u8; 32] = b64(&v["issuer_seeds"]["ed25519"]).try_into().unwrap();
    let ml_seed: [u8; 32] = b64(&v["issuer_seeds"]["ml_dsa_65"]).try_into().unwrap();
    let (derived, private) = hybrid_keypair_from_seeds(&ed_seed, &ml_seed);
    assert_eq!(derived, public);
    let v1 = sign_both(&message, &private);
    assert_eq!(v1.ed25519, ed_sig);

    Fixture {
        ed_pk: public.ed25519.clone().try_into().unwrap(),
        ed_sig,
        ml_v1: v1.ml_dsa_65,
        ml_v2: b64(&v["signature"]["ml_dsa_65"]),
        signable,
        message,
        public,
    }
}

/// (v1 verify_both, v2 verify_delegation_v2, v2 verify_v2_message) results.
fn verify(fx: &Fixture, ed_pk: [u8; 32], ed_sig: [u8; 64]) -> (bool, bool, bool) {
    let key = HybridPublicKey {
        ed25519: ed_pk.to_vec(),
        ml_dsa_65: fx.public.ml_dsa_65.clone(),
    };
    let v1 = HybridSignature {
        ed25519: ed_sig.to_vec(),
        ml_dsa_65: fx.ml_v1.clone(),
    };
    let v2 = HybridSignature {
        ed25519: ed_sig.to_vec(),
        ml_dsa_65: fx.ml_v2.clone(),
    };
    let by_message = verify_v2_message(V2ObjectType::DelegationCertificate, &fx.message, &v2, &key);
    (
        verify_both(&fx.message, &v1, &key).is_ok(),
        verify_delegation_v2(&fx.signable, &v2, &key).is_ok(),
        by_message.is_ok(),
    )
}

fn sig(r: &[u8], s: &[u8]) -> [u8; 64] {
    let mut out = [0; 64];
    out[..32].copy_from_slice(r);
    out[32..].copy_from_slice(s);
    out
}

fn add_le(a: &[u8], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    out
}

/// The RFC 8032 challenge k = SHA-512(R || A || M) mod L.
fn challenge(r: &[u8; 32], a: &[u8; 32], message: &[u8]) -> Scalar {
    let mut h = Sha512::new();
    h.update(r);
    h.update(a);
    h.update(message);
    Scalar::from_bytes_mod_order_wide(&h.finalize().into())
}

/// The eight torsion points, identity first.
fn torsion() -> Vec<EdwardsPoint> {
    let bytes: [u8; 32] = hex::decode(ORDER_EIGHT).unwrap().try_into().unwrap();
    let t = CompressedEdwardsY(bytes).decompress().unwrap();
    let all: Vec<EdwardsPoint> = (0u64..8).map(|k| t * Scalar::from(k)).collect();
    let mut encodings: Vec<[u8; 32]> = all.iter().map(|p| p.compress().to_bytes()).collect();
    encodings.sort();
    encodings.dedup();
    assert_eq!(encodings.len(), 8, "the generator must have order 8");
    assert!(all.iter().all(EdwardsPoint::is_small_order));
    all
}

fn identity() -> [u8; 32] {
    EdwardsPoint::default().compress().to_bytes()
}

#[test]
fn honest_signature_verifies_under_v1_and_v2() {
    let fx = fixture();
    assert_eq!(verify(&fx, fx.ed_pk, fx.ed_sig), (true, true, true));
}

#[test]
fn non_canonical_s_is_rejected_by_v1_and_v2() {
    let fx = fixture();
    let (r, s) = fx.ed_sig.split_at(32);
    // S + L and S + 2L reduce to the same scalar; only canonical S verifies.
    let s_plus_l = add_le(s, &L);
    for s in [s_plus_l, add_le(&s_plus_l, &L), L] {
        assert_eq!(verify(&fx, fx.ed_pk, sig(r, &s)), (false, false, false));
    }
    for bit in 5..8 {
        let mut high = <[u8; 32]>::try_from(s).unwrap();
        high[31] |= 1 << bit;
        assert_eq!(
            verify(&fx, fx.ed_pk, sig(r, &high)),
            (false, false, false),
            "bit {bit}"
        );
    }
}

#[test]
fn altered_r_is_rejected_by_v1_and_v2() {
    let fx = fixture();
    let (r, s) = fx.ed_sig.split_at(32);
    let mut flipped = <[u8; 32]>::try_from(r).unwrap();
    flipped[31] ^= 0x80;
    assert_eq!(
        verify(&fx, fx.ed_pk, sig(&flipped, s)),
        (false, false, false)
    );
    let honest_r = CompressedEdwardsY(r.try_into().unwrap())
        .decompress()
        .unwrap();
    for (i, t) in torsion().iter().enumerate() {
        // Small-order R, and the honest R with a torsion component added.
        let small = t.compress().to_bytes();
        assert_eq!(
            verify(&fx, fx.ed_pk, sig(&small, s)),
            (false, false, false),
            "small R {i}"
        );
        if i > 0 {
            let mixed = (honest_r + t).compress().to_bytes();
            assert_eq!(
                verify(&fx, fx.ed_pk, sig(&mixed, s)),
                (false, false, false),
                "mixed R {i}"
            );
        }
    }
}

#[test]
fn off_curve_public_key_is_rejected_by_v1_and_v2() {
    let fx = fixture();
    // y = 2 has no x on the curve.
    let mut off_curve = [0; 32];
    off_curve[0] = 2;
    assert!(CompressedEdwardsY(off_curve).decompress().is_none());
    assert_eq!(verify(&fx, off_curve, fx.ed_sig), (false, false, false));
}

#[test]
fn non_canonical_r_encoding_is_rejected_by_v1_and_v2() {
    let fx = fixture();
    let id = identity();
    let decoded = CompressedEdwardsY(NON_CANONICAL_IDENTITY)
        .decompress()
        .unwrap();
    assert_eq!(decoded.compress().to_bytes(), id);
    // Under the identity key, R = identity and S = 0 satisfy the cofactorless
    // equation: v1 accepts the canonical R and rejects the non-canonical one.
    assert_eq!(verify(&fx, id, sig(&id, &[0; 32])), (true, false, false));
    assert_eq!(
        verify(&fx, id, sig(&NON_CANONICAL_IDENTITY, &[0; 32])),
        (false, false, false)
    );
}

#[test]
fn v2_rejects_weak_keys_that_satisfy_the_cofactorless_equation() {
    let fx = fixture();
    let id = identity();
    let torsion = torsion();
    let (mut small, mut mixed) = (Vec::new(), Vec::new());

    // Small-order A with R = identity and S = 0: the equation holds exactly
    // when [k]A is the identity.
    for (i, t) in torsion.iter().enumerate() {
        let a = t.compress().to_bytes();
        let v1 = (challenge(&id, &a, &fx.message) * t).is_identity();
        assert_eq!(
            verify(&fx, a, sig(&id, &[0; 32])),
            (v1, false, false),
            "small A {i}"
        );
        small.push(v1);
    }

    // Mixed-order A = aB + T, signed with a: the equation holds exactly when
    // [k]T is the identity.
    let a = Scalar::from_bytes_mod_order([0x33; 32]);
    let r = Scalar::from_bytes_mod_order([0x44; 32]);
    let big_r = (ED25519_BASEPOINT_POINT * r).compress().to_bytes();
    for (i, t) in torsion.iter().enumerate().skip(1) {
        let big_a = (ED25519_BASEPOINT_POINT * a + t).compress().to_bytes();
        let k = challenge(&big_r, &big_a, &fx.message);
        let s = (r + k * a).to_bytes();
        let v1 = (k * t).is_identity();
        assert_eq!(
            verify(&fx, big_a, sig(&big_r, &s)),
            (v1, false, false),
            "mixed A {i}"
        );
        mixed.push(v1);
    }

    // A non-canonical encoding of the identity as A.
    let non_canonical = verify(&fx, NON_CANONICAL_IDENTITY, sig(&id, &[0; 32]));
    assert_eq!(non_canonical, (true, false, false));

    // Both outcomes occur in each class, so the v1 expectations are not
    // vacuous.
    for results in [small, mixed] {
        assert!(results.contains(&true) && results.contains(&false));
    }
}
