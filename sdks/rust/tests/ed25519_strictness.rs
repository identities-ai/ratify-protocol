//! Ed25519 verification strictness at the v1 verify entry point.
//!
//! `verify_both` uses RFC 8032 cofactorless verification (ed25519-dalek
//! `verify`): canonical S is required, R is compared by its encoding, and
//! small-order or mixed-order keys are accepted whenever the cofactorless
//! equation holds.
//!
//! Every case keeps a valid ML-DSA-65 half and changes only the Ed25519 half,
//! so the Ed25519 verifier alone decides. The expected results pin each class
//! in both directions, so an Ed25519 or curve dependency change cannot alter
//! the verifier silently.

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use ratify_protocol::{
    delegation_sign_bytes, hybrid_keypair_from_seeds, sign_both, verify_both, DelegationCert,
    HybridPublicKey, HybridSignature,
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
    message: Vec<u8>,
    public: HybridPublicKey,
    ed_pk: [u8; 32],
    ed_sig: [u8; 64],
    ml_sig: Vec<u8>,
}

/// The honest case is the first delegation of the shared v1
/// `happy_path_depth_1` vector, produced by the Go reference, so it does not
/// depend on this SDK's Ed25519 signer.
fn fixture() -> Fixture {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testvectors/v1/happy_path_depth_1.json"
    );
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let cert: DelegationCert = serde_json::from_value(v["cert_chain"][0].clone()).unwrap();
    let message = delegation_sign_bytes(&cert);
    let public = cert.issuer_pub_key.clone();
    let ed_sig: [u8; 64] = cert.signature.ed25519.clone().try_into().unwrap();

    // This SDK derives the issuer's key from its seeds and produces the same
    // Ed25519 signature bytes.
    let issuer = &v["entities"][0];
    let seed = |field: &str| -> [u8; 32] {
        hex::decode(issuer[field].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    let (derived, private) =
        hybrid_keypair_from_seeds(&seed("ed25519_seed_hex"), &seed("ml_dsa_65_seed_hex"));
    assert_eq!(derived, public);
    assert_eq!(sign_both(&message, &private).ed25519, ed_sig);

    Fixture {
        ed_pk: public.ed25519.clone().try_into().unwrap(),
        ed_sig,
        ml_sig: cert.signature.ml_dsa_65.clone(),
        message,
        public,
    }
}

/// The `verify_both` result for an Ed25519 key and signature.
fn verify(fx: &Fixture, ed_pk: [u8; 32], ed_sig: [u8; 64]) -> bool {
    let key = HybridPublicKey {
        ed25519: ed_pk.to_vec(),
        ml_dsa_65: fx.public.ml_dsa_65.clone(),
    };
    let signature = HybridSignature {
        ed25519: ed_sig.to_vec(),
        ml_dsa_65: fx.ml_sig.clone(),
    };
    verify_both(&fx.message, &signature, &key).is_ok()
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

/// The order of a point aB + T: the identity, small-order (a = 0),
/// prime-order (T = identity) or mixed-order.
const KINDS: [&str; 4] = ["identity", "small-order", "prime-order", "mixed-order"];

fn kind(scalar: Scalar, torsion_index: usize) -> &'static str {
    KINDS[usize::from(scalar != Scalar::ZERO) * 2 + usize::from(torsion_index != 0)]
}

/// A key and signature built from torsion components, with the result of
/// the cofactorless equation [S]B = R + [k]A for the message.
struct TorsionCase {
    a_kind: &'static str,
    r_kind: &'static str,
    a: [u8; 32],
    sig: [u8; 64],
    cofactorless: bool,
}

/// A = aB + T_A and R = rB + T_R with S = r + [k]a, for every torsion point
/// T_A and T_R and with a and r each either 0 or a fixed scalar. Then
/// [S]B - [k]A = rB - [k]T_A, so the equation holds exactly when
/// T_R = -[k]T_A. The expectation is computed from the curve arithmetic, not
/// from a verifier. Honest signatures (prime-order A and R) are left out.
fn torsion_cases(message: &[u8]) -> Vec<TorsionCase> {
    let torsion = torsion();
    let a_scalars = [Scalar::ZERO, Scalar::from_bytes_mod_order([0x33; 32])];
    let r_scalars = [Scalar::ZERO, Scalar::from_bytes_mod_order([0x44; 32])];
    let mut cases = Vec::new();
    for a in a_scalars {
        for (i, t_a) in torsion.iter().enumerate() {
            let big_a = (ED25519_BASEPOINT_POINT * a + t_a).compress().to_bytes();
            for r in r_scalars {
                for (j, t_r) in torsion.iter().enumerate() {
                    let (a_kind, r_kind) = (kind(a, i), kind(r, j));
                    if a_kind == "prime-order" && r_kind == "prime-order" {
                        continue;
                    }
                    let big_r = (ED25519_BASEPOINT_POINT * r + t_r).compress().to_bytes();
                    let k = challenge(&big_r, &big_a, message);
                    cases.push(TorsionCase {
                        a_kind,
                        r_kind,
                        a: big_a,
                        sig: sig(&big_r, &(r + k * a).to_bytes()),
                        cofactorless: *t_r == -(k * t_a),
                    });
                }
            }
        }
    }
    cases
}

/// For each kind of A and each kind of R, some cases satisfy the cofactorless
/// equation and some do not, so the expectations are not vacuous.
fn assert_both_outcomes(cases: &[TorsionCase]) {
    for kind in KINDS {
        let by_a: Vec<bool> = cases
            .iter()
            .filter(|c| c.a_kind == kind)
            .map(|c| c.cofactorless)
            .collect();
        let by_r: Vec<bool> = cases
            .iter()
            .filter(|c| c.r_kind == kind)
            .map(|c| c.cofactorless)
            .collect();
        assert!(by_a.contains(&true) && by_a.contains(&false), "{kind} A");
        assert!(by_r.contains(&true) && by_r.contains(&false), "{kind} R");
    }
}

#[test]
fn honest_signature_verifies() {
    let fx = fixture();
    assert!(verify(&fx, fx.ed_pk, fx.ed_sig));
}

#[test]
fn non_canonical_s_is_rejected() {
    let fx = fixture();
    let (r, s) = fx.ed_sig.split_at(32);
    // S + L and S + 2L reduce to the same scalar; only canonical S verifies.
    let s_plus_l = add_le(s, &L);
    for s in [s_plus_l, add_le(&s_plus_l, &L), L] {
        assert!(!verify(&fx, fx.ed_pk, sig(r, &s)));
    }
    for bit in 5..8 {
        let mut high = <[u8; 32]>::try_from(s).unwrap();
        high[31] |= 1 << bit;
        assert!(!verify(&fx, fx.ed_pk, sig(r, &high)), "bit {bit}");
    }
}

#[test]
fn altered_r_is_rejected() {
    let fx = fixture();
    let (r, s) = fx.ed_sig.split_at(32);
    let mut flipped = <[u8; 32]>::try_from(r).unwrap();
    flipped[31] ^= 0x80;
    assert!(!verify(&fx, fx.ed_pk, sig(&flipped, s)));
    let honest_r = CompressedEdwardsY(r.try_into().unwrap())
        .decompress()
        .unwrap();
    for (i, t) in torsion().iter().enumerate() {
        // Small-order R, and the honest R with a torsion component added.
        let small = t.compress().to_bytes();
        assert!(!verify(&fx, fx.ed_pk, sig(&small, s)), "small R {i}");
        if i > 0 {
            let mixed = (honest_r + t).compress().to_bytes();
            assert!(!verify(&fx, fx.ed_pk, sig(&mixed, s)), "mixed R {i}");
        }
    }
}

#[test]
fn off_curve_public_key_is_rejected() {
    let fx = fixture();
    // y = 2 has no x on the curve.
    let mut off_curve = [0; 32];
    off_curve[0] = 2;
    assert!(CompressedEdwardsY(off_curve).decompress().is_none());
    assert!(!verify(&fx, off_curve, fx.ed_sig));
}

#[test]
fn non_canonical_r_encoding_is_rejected() {
    let fx = fixture();
    let id = identity();
    let decoded = CompressedEdwardsY(NON_CANONICAL_IDENTITY)
        .decompress()
        .unwrap();
    assert_eq!(decoded.compress().to_bytes(), id);
    // Under the identity key, R = identity and S = 0 satisfy the cofactorless
    // equation: the canonical R is accepted and the non-canonical one is not.
    assert!(verify(&fx, id, sig(&id, &[0; 32])));
    assert!(!verify(&fx, id, sig(&NON_CANONICAL_IDENTITY, &[0; 32])));
}

#[test]
fn torsion_cases_follow_the_cofactorless_equation() {
    let fx = fixture();
    let cases = torsion_cases(&fx.message);
    assert_both_outcomes(&cases);
    for (i, c) in cases.iter().enumerate() {
        assert_eq!(
            verify(&fx, c.a, c.sig),
            c.cofactorless,
            "{} A, {} R {i}",
            c.a_kind,
            c.r_kind
        );
    }

    // A non-canonical encoding of the identity as A.
    let id = identity();
    assert!(verify(&fx, NON_CANONICAL_IDENTITY, sig(&id, &[0; 32])));
}
