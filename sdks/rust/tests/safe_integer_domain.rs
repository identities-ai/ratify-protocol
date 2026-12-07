//! Canonical JSON may not carry an integer beyond 2^53-1 (SPEC §6.2). Go's
//! encoder refuses it for every v1 signed object; these tests pin the same
//! boundary for each Rust builder: 2^53-1 encodes, 2^53 is refused with Go's
//! message. Rust used to build these bytes, so it signed objects Go refused.

use ratify_protocol::{
    bundle_hash, chain_hash, delegation_sign_bytes, key_rotation_sign_bytes,
    revocation_push_sign_bytes, revocation_sign_bytes, session_token_sign_bytes,
    transaction_receipt_sign_bytes, verify_key_rotation_statement, verify_revocation_list,
    witness_entry_sign_bytes, DelegationCert, KeyRotationStatement, ProofBundle, RevocationList,
    RevocationPush, SessionToken, TransactionReceipt, WitnessEntry,
};
use serde_json::Value;
use std::path::PathBuf;

const MAX_SAFE: i64 = (1 << 53) - 1;

fn fixture(name: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testvectors/v1")
        .join(name);
    serde_json::from_str(&std::fs::read_to_string(p).expect("read fixture")).expect("parse fixture")
}

fn at<T: serde::de::DeserializeOwned>(name: &str, path: &[&str]) -> T {
    let mut v = fixture(name);
    for k in path {
        v = match k.parse::<usize>() {
            Ok(i) => v[i].take(),
            Err(_) => v[*k].take(),
        };
    }
    serde_json::from_value(v).expect("decode")
}

fn assert_boundary<T, F, G>(mut obj: T, set: F, build: G)
where
    F: Fn(&mut T, i64),
    G: Fn(&T) -> Result<Vec<u8>, String>,
{
    set(&mut obj, MAX_SAFE);
    assert!(build(&obj).is_ok(), "2^53-1 must encode");
    set(&mut obj, MAX_SAFE + 1);
    assert_eq!(
        build(&obj).unwrap_err(),
        "canonical JSON: integer 9007199254740992 outside the safe-integer range [-(2^53-1), 2^53-1]"
    );
    set(&mut obj, -(MAX_SAFE + 1));
    assert!(build(&obj).is_err(), "-2^53 must be refused");
}

#[test]
fn every_signed_object_refuses_integers_beyond_the_safe_range() {
    let rev: RevocationList = at("revocation_list_signature_valid.json", &["revocation_list"]);
    assert_boundary(rev, |o, v| o.updated_at = v, revocation_sign_bytes);
    let push: RevocationPush = at("revocation_push_valid.json", &["revocation_push"]);
    assert_boundary(push, |o, v| o.seq_no = v, revocation_push_sign_bytes);
    let entry: WitnessEntry = at("witness_entry_valid.json", &["witness_entry"]);
    assert_boundary(entry, |o, v| o.timestamp = v, witness_entry_sign_bytes);
    let stmt: KeyRotationStatement = at("key_rotation_valid.json", &["key_rotation"]);
    assert_boundary(stmt, |o, v| o.rotated_at = v, key_rotation_sign_bytes);
    let token: SessionToken = at("reject_session_token_wrong_secret.json", &["session_token", "token"]);
    assert_boundary(token, |o, v| o.valid_until = v, session_token_sign_bytes);
    let receipt: TransactionReceipt =
        at("reject_transaction_receipt_wrong_party_key.json", &["transaction_receipt"]);
    assert_boundary(receipt, |o, v| o.created_at = v, transaction_receipt_sign_bytes);
    let cert: DelegationCert = at("constraint_max_amount_at_cap_accept.json", &["cert_chain", "0"]);
    assert_boundary(cert, |o, v| o.expires_at = v, delegation_sign_bytes);
}

#[test]
fn verifiers_fail_closed_instead_of_signing_out_of_range_bytes() {
    let mut rev: RevocationList = at("revocation_list_signature_valid.json", &["revocation_list"]);
    rev.updated_at = MAX_SAFE + 1;
    let issuer: ratify_protocol::HybridPublicKey = at(
        "revocation_list_signature_valid.json",
        &["entities", "0", "public_key"],
    );
    assert!(!verify_revocation_list(&rev, &issuer));
    let mut stmt: KeyRotationStatement = at("key_rotation_valid.json", &["key_rotation"]);
    stmt.rotated_at = MAX_SAFE + 1;
    assert!(verify_key_rotation_statement(&stmt)
        .unwrap_err()
        .starts_with("serializing key rotation for verification: canonical JSON: integer"));
}

#[test]
fn bundle_and_chain_hash_refuse_the_shared_vector() {
    let bundle: ProofBundle =
        at("constraint_max_amount_beyond_safe_integer_rejected.json", &["bundle"]);
    assert_eq!(
        bundle_hash(&bundle).unwrap_err(),
        "canonicalizing bundle for hash: canonical JSON: integer 10000000000000000 outside the safe-integer range [-(2^53-1), 2^53-1]"
    );
    assert!(chain_hash(&bundle.delegations)
        .unwrap_err()
        .starts_with("cert 0: canonical JSON: integer 10000000000000000"));
}

/// A float field spelled as an integer token beyond 2^53-1 is refused on the
/// wire, as Go's wire check does; the exponent spelling decodes.
#[test]
fn wire_refuses_an_out_of_range_integer_spelling_as_go_does() {
    use ratify_protocol::{decode_delegation_cert, decode_proof_bundle};
    let fx = fixture("constraint_max_amount_beyond_safe_integer_rejected.json");
    let want = "wire: integer 10000000000000000 outside the safe-integer range [-(2^53-1), 2^53-1]";
    let cert = serde_json::to_string(&fx["cert_chain"][0]).unwrap();
    let bundle = serde_json::to_string(&fx["bundle"]).unwrap();
    assert!(cert.contains("\"max_amount\":1e+16"), "{cert}");
    assert!(decode_delegation_cert(cert.as_bytes()).is_ok());
    assert!(decode_proof_bundle(bundle.as_bytes()).is_ok());
    let cert = cert.replace("1e+16", "10000000000000000");
    let bundle = bundle.replace("1e+16", "10000000000000000");
    assert_eq!(decode_delegation_cert(cert.as_bytes()).unwrap_err(), want);
    assert_eq!(decode_proof_bundle(bundle.as_bytes()).unwrap_err(), want);
}
