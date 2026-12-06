//! Signer-output failure at the C ABI (SPEC §8.1).
//!
//! When the Rust signer refuses its own RFC 8032 output it panics, because
//! `sign_both` has no error result. Every C export that signs must catch that
//! in `catch_signing` and return its documented error with no output, so the
//! host process survives and never receives a signature. These tests make
//! the real signer panic inside `sign_both` (a truncated ML-DSA-65 secret
//! key in the handle; no key can be made to yield an identity nonce point)
//! and drive each signing export into it. A signing call outside the guard
//! would unwind into an `extern "C"` function, which aborts the test
//! process. The signer's own refusal of an identity nonce point is tested
//! in the Rust SDK. A new signing export needs a test here.

use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::ptr;

use ratify_protocol::HybridPrivateKey;

use crate::*;

const SIGNING_FAILED: &str = "signing failed; no signature emitted";
const NOW: i64 = 1_800_000_000;

fn sentinel<T>() -> *mut T {
    // A non-NULL value no export would ever write; it must not survive a failure.
    ptr::NonNull::dangling().as_ptr()
}

unsafe fn take_err(err: *mut c_char) -> String {
    assert!(!err.is_null(), "a refused signature must write err_out");
    let s = CStr::from_ptr(err).to_str().unwrap().to_owned();
    ratify_error_free(err);
    s
}

/// Makes `sign_both` panic for this key until the returned bytes are put back.
unsafe fn break_signer(key: *mut HybridPrivateKey) -> Vec<u8> {
    let saved = (*key).ml_dsa_65.clone();
    (*key).ml_dsa_65.truncate(16);
    saved
}

struct Setup {
    root: *mut RatifyHumanRoot,
    agent: *mut RatifyAgent,
    cert_json: CString,
    bundle: *mut RatifyProofBundle,
    result: *mut RatifyVerifyResult,
}

unsafe fn setup() -> Setup {
    let mut root = ptr::null_mut();
    assert_eq!(ratify_human_root_generate(&mut root), RatifyStatus::RatifyOk);
    let (name, kind) = (CString::new("signer-output").unwrap(), CString::new("test").unwrap());
    let mut agent = ptr::null_mut();
    assert_eq!(ratify_agent_generate(name.as_ptr(), kind.as_ptr(), &mut agent), RatifyStatus::RatifyOk);
    let scopes = CString::new(r#"["meeting:attend"]"#).unwrap();
    let (mut cert, mut err) = (ptr::null_mut(), ptr::null_mut());
    assert_eq!(
        ratify_delegation_issue(root, agent, scopes.as_ptr(), NOW, NOW + 3600, &mut cert, &mut err),
        RatifyStatus::RatifyOk
    );
    let cert_ptr = ratify_delegation_cert_to_json(cert, &mut err);
    let cert_json = CString::new(CStr::from_ptr(cert_ptr).to_bytes()).unwrap();
    ratify_string_free(cert_ptr);
    ratify_delegation_cert_free(cert);
    let challenge = [7u8; 32];
    let mut bundle = ptr::null_mut();
    assert_eq!(
        ratify_proof_bundle_create(agent, cert_json.as_ptr(), challenge.as_ptr(), 32, NOW, &mut bundle, &mut err),
        RatifyStatus::RatifyOk
    );
    let bundle_json = ratify_proof_bundle_to_json(bundle, &mut err);
    let scope = CString::new("meeting:attend").unwrap();
    let mut result = ptr::null_mut();
    assert_eq!(ratify_verify_bundle(bundle_json, scope.as_ptr(), NOW, &mut result, &mut err), RatifyStatus::RatifyOk);
    ratify_string_free(bundle_json);
    Setup { root, agent, cert_json, bundle, result }
}

unsafe fn teardown(s: Setup) {
    ratify_verify_result_free(s.result);
    ratify_proof_bundle_free(s.bundle);
    ratify_agent_free(s.agent);
    ratify_human_root_free(s.root);
}

/// Runs a status-returning export twice: with a failing signer, it must
/// return RatifyErrCrypto with `*out` NULL and the error set; with the key
/// restored, it must succeed, so one refused signature does not leave the
/// library unusable.
unsafe fn check_status_export<T>(
    name: &str,
    key: *mut HybridPrivateKey,
    mut call: impl FnMut(*mut *mut T, *mut *mut c_char) -> RatifyStatus,
    free: unsafe extern "C" fn(*mut T),
) {
    let (mut out, mut err) = (sentinel::<T>(), ptr::null_mut());
    let saved = break_signer(key);
    assert_eq!(call(&mut out, &mut err), RatifyStatus::RatifyErrCrypto, "{name}");
    (*key).ml_dsa_65 = saved;
    assert!(out.is_null(), "{name} left an output after a refused signature");
    assert_eq!(take_err(err), SIGNING_FAILED, "{name}");

    let (mut out, mut err) = (ptr::null_mut(), ptr::null_mut());
    assert_eq!(call(&mut out, &mut err), RatifyStatus::RatifyOk, "{name} after a refused signature");
    assert!(!out.is_null() && err.is_null(), "{name}");
    free(out);
}

/// The same for an export that returns a string: NULL and the error set.
unsafe fn check_string_export(name: &str, key: *mut HybridPrivateKey, mut call: impl FnMut(*mut *mut c_char) -> *mut c_char) {
    let mut err = ptr::null_mut();
    let saved = break_signer(key);
    let out = call(&mut err);
    (*key).ml_dsa_65 = saved;
    assert!(out.is_null(), "{name} returned a signature after a refused signature");
    assert_eq!(take_err(err), SIGNING_FAILED, "{name}");

    let mut err = ptr::null_mut();
    let out = call(&mut err);
    assert!(!out.is_null() && err.is_null(), "{name} after a refused signature");
    ratify_string_free(out);
}

#[test]
fn delegation_issue() {
    unsafe {
        let s = setup();
        let scopes = CString::new(r#"["meeting:attend"]"#).unwrap();
        check_status_export(
            "ratify_delegation_issue",
            ptr::addr_of_mut!((*s.root).1),
            |out, err| ratify_delegation_issue(s.root, s.agent, scopes.as_ptr(), NOW, NOW + 3600, out, err),
            ratify_delegation_cert_free,
        );
        teardown(s);
    }
}

#[test]
fn proof_bundle_create() {
    unsafe {
        let s = setup();
        let challenge = [8u8; 32];
        check_status_export(
            "ratify_proof_bundle_create",
            ptr::addr_of_mut!((*s.agent).1),
            |out, err| ratify_proof_bundle_create(s.agent, s.cert_json.as_ptr(), challenge.as_ptr(), 32, NOW, out, err),
            ratify_proof_bundle_free,
        );
        teardown(s);
    }
}

#[test]
fn proof_bundle_create_with_context() {
    unsafe {
        let s = setup();
        let (challenge, context) = ([8u8; 32], [9u8; 32]);
        check_status_export(
            "ratify_proof_bundle_create_with_context",
            ptr::addr_of_mut!((*s.agent).1),
            |out, err| {
                ratify_proof_bundle_create_with_context(
                    s.agent, s.cert_json.as_ptr(), challenge.as_ptr(), 32, NOW, context.as_ptr(), 32, out, err,
                )
            },
            ratify_proof_bundle_free,
        );
        teardown(s);
    }
}

#[test]
fn receipt_issue() {
    unsafe {
        let s = setup();
        check_status_export(
            "ratify_receipt_issue",
            ptr::addr_of_mut!((*s.root).1),
            |out, err| ratify_receipt_issue(s.bundle, s.result, s.root, ptr::null(), 0, NOW, out, err),
            ratify_receipt_free,
        );
        teardown(s);
    }
}

#[test]
fn revocation_list_issue() {
    unsafe {
        let s = setup();
        let revoked = CString::new(r#"["cert-1"]"#).unwrap();
        check_status_export(
            "ratify_revocation_list_issue",
            ptr::addr_of_mut!((*s.root).1),
            |out, err| ratify_revocation_list_issue(s.root, revoked.as_ptr(), NOW, out, err),
            ratify_revocation_list_free,
        );
        teardown(s);
    }
}

#[test]
fn revocation_push_issue() {
    unsafe {
        let s = setup();
        let revoked = CString::new(r#"["cert-1"]"#).unwrap();
        check_status_export(
            "ratify_revocation_push_issue",
            ptr::addr_of_mut!((*s.root).1),
            |out, err| ratify_revocation_push_issue(s.root, revoked.as_ptr(), 1, NOW, out, err),
            ratify_revocation_push_free,
        );
        teardown(s);
    }
}

#[test]
fn witness_entry_issue() {
    unsafe {
        let s = setup();
        let data = b"entry";
        check_status_export(
            "ratify_witness_entry_issue",
            ptr::addr_of_mut!((*s.root).1),
            |out, err| ratify_witness_entry_issue(s.root, data.as_ptr(), data.len(), NOW, ptr::null(), 0, out, err),
            ratify_witness_entry_free,
        );
        teardown(s);
    }
}

#[test]
fn key_rotation_issue() {
    unsafe {
        let s = setup();
        let mut new_root = ptr::null_mut();
        assert_eq!(ratify_human_root_generate(&mut new_root), RatifyStatus::RatifyOk);
        let reason = CString::new("routine").unwrap();
        check_status_export(
            "ratify_key_rotation_issue",
            ptr::addr_of_mut!((*new_root).1),
            |out, err| ratify_key_rotation_issue(s.root, new_root, reason.as_ptr(), NOW, out, err),
            ratify_key_rotation_free,
        );
        ratify_human_root_free(new_root);
        teardown(s);
    }
}

#[test]
fn agent_sign_challenge() {
    unsafe {
        let s = setup();
        let (challenge, context, stream) = ([8u8; 32], [9u8; 32], [10u8; 32]);
        // All three dispatch arms: plain, session context, and stream.
        check_string_export("ratify_agent_sign_challenge", ptr::addr_of_mut!((*s.agent).1), |err| {
            ratify_agent_sign_challenge(s.agent, challenge.as_ptr(), 32, NOW, ptr::null(), 0, ptr::null(), 0, 0, err)
        });
        check_string_export("ratify_agent_sign_challenge (session context)", ptr::addr_of_mut!((*s.agent).1), |err| {
            ratify_agent_sign_challenge(s.agent, challenge.as_ptr(), 32, NOW, context.as_ptr(), 32, ptr::null(), 0, 0, err)
        });
        check_string_export("ratify_agent_sign_challenge (stream)", ptr::addr_of_mut!((*s.agent).1), |err| {
            ratify_agent_sign_challenge(s.agent, challenge.as_ptr(), 32, NOW, context.as_ptr(), 32, stream.as_ptr(), 32, 1, err)
        });
        teardown(s);
    }
}

#[test]
fn transaction_receipt_sign_party() {
    unsafe {
        let s = setup();
        let agent_id = (*s.agent).0.id.clone();
        let receipt = serde_json::json!({
            "version": 1,
            "transaction_id": "tx-1",
            "created_at": NOW,
            "terms_schema_uri": "https://example.com/schema/transfer",
            "terms_canonical_json": "e30=",
            "parties": [{
                "party_id": agent_id,
                "role": "sender",
                "agent_id": agent_id,
                "agent_pub_key": (*s.agent).0.public_key,
                "proof_bundle": (*s.bundle).0
            }],
            "party_signatures": []
        });
        let receipt = CString::new(receipt.to_string()).unwrap();
        let party = CString::new(agent_id.as_str()).unwrap();
        check_string_export("ratify_transaction_receipt_sign_party", ptr::addr_of_mut!((*s.agent).1), |err| {
            ratify_transaction_receipt_sign_party(receipt.as_ptr(), party.as_ptr(), s.agent, err)
        });
        teardown(s);
    }
}
