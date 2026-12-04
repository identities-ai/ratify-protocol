//! Ed25519 verification strictness at the public verify entry points.
//!
//! v1 `verify_both` (SPEC §8.2.1) and v2 `verify_delegation_v2` and
//! `verify_v2_message` (SPEC-v2 §2.2) apply the same acceptance algorithm:
//! they check the encodings first (canonical, non-identity, prime-order A
//! and R; canonical S) and then call `verify_strict`. The v2 offline-device
//! reference checks component acknowledgements with cofactorless `verify`.
//!
//! Every case keeps a valid ML-DSA-65 half and changes only the Ed25519 half,
//! so the Ed25519 verifier alone decides. The expected results pin each class
//! in both directions, so an Ed25519 or curve dependency change cannot alter
//! either verifier silently.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use ratify_protocol::v2::reference::{
    verify_device_acknowledgement_test_only, DeviceAcknowledgementTestOnly, DeviceComponentTestOnly,
};
use ratify_protocol::v2::{
    verify_v2_message, V2AuthoritativeClock, V2Context, V2ObjectType, V2StoreError,
};
use ratify_protocol::{
    delegation_signature_message_v2, hybrid_keypair_from_seeds, sign_both, verify_both,
    verify_delegation_v2, HybridPublicKey, HybridSignature,
};
use sha2::{Digest, Sha512};
use std::sync::Arc;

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
    ed_seed: [u8; 32],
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
        ed_seed,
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

/// RFC 8032 Ed25519 signing from a 32-byte seed, computed from the curve
/// arithmetic rather than through ed25519-dalek's signer.
fn rfc8032_sign(seed: &[u8; 32], message: &[u8]) -> ([u8; 32], [u8; 64]) {
    let h = Sha512::digest(seed);
    let mut clamped: [u8; 32] = h[..32].try_into().unwrap();
    clamped[0] &= 248;
    clamped[31] &= 127;
    clamped[31] |= 64;
    let a = Scalar::from_bytes_mod_order(clamped);
    let big_a = (ED25519_BASEPOINT_POINT * a).compress().to_bytes();
    let mut hr = Sha512::new();
    hr.update(&h[32..]);
    hr.update(message);
    let r = Scalar::from_bytes_mod_order_wide(&hr.finalize().into());
    let big_r = (ED25519_BASEPOINT_POINT * r).compress().to_bytes();
    let k = challenge(&big_r, &big_a, message);
    (big_a, sig(&big_r, &(r + k * a).to_bytes()))
}

/// The offline-device component's security clock, fixed for the test.
struct FixedClock;

impl V2AuthoritativeClock for FixedClock {
    fn authoritative_time_v2(&self, _: &V2Context) -> Result<i64, V2StoreError> {
        Ok(1_767_225_600)
    }
}

/// The byte string a device component signs (Go `deviceAckMessage`).
fn device_message(ack: &DeviceAcknowledgementTestOnly) -> Vec<u8> {
    let lp = |m: &mut Vec<u8>, b: &[u8]| {
        m.extend_from_slice(&(b.len() as u64).to_be_bytes());
        m.extend_from_slice(b);
    };
    let mut m = b"ratify-test-device-checkpoint-v2\0".to_vec();
    lp(&mut m, ack.log_id.as_bytes());
    m.extend_from_slice(&(ack.sequence as u64).to_be_bytes());
    lp(&mut m, &ack.entry_hash);
    lp(&mut m, &ack.state_digest);
    m.extend_from_slice(&(ack.timestamp as u64).to_be_bytes());
    m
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
    // equation; the identity key is rejected with either R encoding.
    assert_eq!(verify(&fx, id, sig(&id, &[0; 32])), (false, false, false));
    assert_eq!(
        verify(&fx, id, sig(&NON_CANONICAL_IDENTITY, &[0; 32])),
        (false, false, false)
    );
}

#[test]
fn v1_and_v2_reject_torsion_cases_that_satisfy_the_cofactorless_equation() {
    let fx = fixture();
    let cases = torsion_cases(&fx.message);
    assert_both_outcomes(&cases);
    for (i, c) in cases.iter().enumerate() {
        assert_eq!(
            verify(&fx, c.a, c.sig),
            (false, false, false),
            "{} A, {} R {i}",
            c.a_kind,
            c.r_kind
        );
    }

    // A non-canonical encoding of the identity as A.
    let id = identity();
    let non_canonical = verify(&fx, NON_CANONICAL_IDENTITY, sig(&id, &[0; 32]));
    assert_eq!(non_canonical, (false, false, false));
}

#[test]
fn offline_device_acknowledgement_uses_cofactorless_verification() {
    let fx = fixture();
    // The reference signer reproduces the shared vector's key and signature.
    assert_eq!(
        rfc8032_sign(&fx.ed_seed, &fx.message),
        (fx.ed_pk, fx.ed_sig)
    );

    let component = DeviceComponentTestOnly::new(&fx.ed_seed, 1, Arc::new(FixedClock)).unwrap();
    assert_eq!(component.public_key(), fx.ed_pk);
    component.provision_state(&[0; 48]).unwrap();
    let ack = component
        .commit(
            &V2Context::background(),
            "device-log",
            1,
            &[0; 48],
            &[1; 48],
            &[0; 48],
        )
        .unwrap();
    let message = device_message(&ack);
    let (pk, honest) = rfc8032_sign(&fx.ed_seed, &message);
    assert_eq!(ack.signature, honest);
    let accepts = |a: [u8; 32], s: [u8; 64]| {
        let mut record = ack.clone();
        record.signature = s.to_vec();
        verify_device_acknowledgement_test_only(&a, &record).is_ok()
    };
    assert!(accepts(pk, honest));

    // Non-canonical S.
    let (r, s) = honest.split_at(32);
    let s_plus_l = add_le(s, &L);
    for s in [s_plus_l, add_le(&s_plus_l, &L), L] {
        assert!(!accepts(pk, sig(r, &s)));
    }
    for bit in 5..8 {
        let mut high = <[u8; 32]>::try_from(s).unwrap();
        high[31] |= 1 << bit;
        assert!(!accepts(pk, sig(r, &high)), "bit {bit}");
    }

    // Altered R: sign flip, small-order R, and torsion added to the honest R.
    let mut flipped = <[u8; 32]>::try_from(r).unwrap();
    flipped[31] ^= 0x80;
    assert!(!accepts(pk, sig(&flipped, s)));
    let honest_r = CompressedEdwardsY(r.try_into().unwrap())
        .decompress()
        .unwrap();
    let torsion = torsion();
    for (i, t) in torsion.iter().enumerate() {
        assert!(
            !accepts(pk, sig(&t.compress().to_bytes(), s)),
            "small R {i}"
        );
        if i > 0 {
            let mixed = (honest_r + t).compress().to_bytes();
            assert!(!accepts(pk, sig(&mixed, s)), "mixed R {i}");
        }
    }

    // Off-curve A.
    let mut off_curve = [0; 32];
    off_curve[0] = 2;
    assert!(!accepts(off_curve, honest));

    // Identity A with R = identity and S = 0: the canonical R is accepted and
    // the non-canonical R is rejected, as under cofactorless RFC 8032
    // verification.
    let id = identity();
    assert!(accepts(id, sig(&id, &[0; 32])));
    assert!(!accepts(id, sig(&NON_CANONICAL_IDENTITY, &[0; 32])));
    assert!(accepts(NON_CANONICAL_IDENTITY, sig(&id, &[0; 32])));

    // Torsion in A and R: accepted exactly when the cofactorless equation
    // holds.
    let cases = torsion_cases(&message);
    assert_both_outcomes(&cases);
    for (i, c) in cases.iter().enumerate() {
        assert_eq!(
            accepts(c.a, c.sig),
            c.cofactorless,
            "{} A, {} R {i}",
            c.a_kind,
            c.r_kind
        );
    }
}
