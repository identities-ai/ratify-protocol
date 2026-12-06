//! Signer-output failure at the C ABI (SPEC §8.1).
//!
//! When the Rust signer refuses its own RFC 8032 output, it panics, because
//! `sign_both` has no error result. Every C export that signs must catch
//! that inside `catch_signing` and return its documented error with no
//! output, so a host process survives and never receives a signature. These
//! tests drive the real exports through the test-only
//! `signing-failure-test-hook` injection point, and statically check that
//! every signing call in the C crate goes through the guard. The signer's
//! own refusal of an identity nonce point is tested in the Rust SDK.

use std::ffi::{CStr, CString};
use std::fs;
use std::os::raw::c_char;
use std::path::PathBuf;
use std::ptr;

use ratify_c::test_hook::fail_next_signing;
use ratify_c::{
    ratify_agent_free, ratify_agent_generate, ratify_delegation_cert_free, ratify_delegation_issue,
    ratify_error_free, ratify_human_root_free, ratify_human_root_generate, RatifyAgent,
    RatifyDelegationCert, RatifyHumanRoot, RatifyStatus,
};
use ratify_c::advanced::{
    ratify_agent_sign_challenge, ratify_key_rotation_free, ratify_key_rotation_issue,
    RatifyKeyRotation,
};

const SIGNING_FAILED: &str = "signing failed; no signature emitted";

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

unsafe fn root() -> *mut RatifyHumanRoot {
    let mut out = ptr::null_mut();
    assert_eq!(ratify_human_root_generate(&mut out), RatifyStatus::RatifyOk);
    out
}

unsafe fn agent() -> *mut RatifyAgent {
    let name = CString::new("signer-output").unwrap();
    let kind = CString::new("test").unwrap();
    let mut out = ptr::null_mut();
    assert_eq!(ratify_agent_generate(name.as_ptr(), kind.as_ptr(), &mut out), RatifyStatus::RatifyOk);
    out
}

#[test]
fn delegation_issue_returns_crypto_error_and_no_certificate() {
    unsafe {
        let (issuer, subject) = (root(), agent());
        let scopes = CString::new(r#"["meeting:attend"]"#).unwrap();
        let issue = |out: &mut *mut RatifyDelegationCert, err: &mut *mut c_char| {
            ratify_delegation_issue(issuer, subject, scopes.as_ptr(), 1_800_000_000, 1_800_003_600, out, err)
        };

        let (mut out, mut err) = (sentinel(), ptr::null_mut());
        fail_next_signing();
        assert_eq!(issue(&mut out, &mut err), RatifyStatus::RatifyErrCrypto);
        assert!(out.is_null());
        assert_eq!(take_err(err), SIGNING_FAILED);

        // The host keeps working: the next call signs normally.
        let (mut out, mut err) = (ptr::null_mut(), ptr::null_mut());
        assert_eq!(issue(&mut out, &mut err), RatifyStatus::RatifyOk);
        assert!(!out.is_null() && err.is_null());
        ratify_delegation_cert_free(out);
        ratify_agent_free(subject);
        ratify_human_root_free(issuer);
    }
}

#[test]
fn key_rotation_issue_returns_crypto_error_and_no_statement() {
    unsafe {
        let (old, new) = (root(), root());
        let reason = CString::new("routine").unwrap();
        let mut out: *mut RatifyKeyRotation = sentinel();
        let mut err = ptr::null_mut();
        fail_next_signing();
        assert_eq!(
            ratify_key_rotation_issue(old, new, reason.as_ptr(), 1_800_000_000, &mut out, &mut err),
            RatifyStatus::RatifyErrCrypto
        );
        assert!(out.is_null());
        assert_eq!(take_err(err), SIGNING_FAILED);

        let (mut out, mut err) = (ptr::null_mut(), ptr::null_mut());
        assert_eq!(
            ratify_key_rotation_issue(old, new, reason.as_ptr(), 1_800_000_000, &mut out, &mut err),
            RatifyStatus::RatifyOk
        );
        ratify_key_rotation_free(out);
        ratify_human_root_free(new);
        ratify_human_root_free(old);
    }
}

#[test]
fn agent_sign_challenge_returns_null_and_an_error() {
    unsafe {
        let a = agent();
        let challenge = [7u8; 32];
        let sign = |err: &mut *mut c_char| {
            ratify_agent_sign_challenge(a, challenge.as_ptr(), challenge.len(), 1_800_000_000, ptr::null(), 0, ptr::null(), 0, 0, err)
        };

        let mut err = ptr::null_mut();
        fail_next_signing();
        assert!(sign(&mut err).is_null());
        assert_eq!(take_err(err), SIGNING_FAILED);

        let mut err = ptr::null_mut();
        let sig = sign(&mut err);
        assert!(!sig.is_null() && err.is_null());
        ratify_c::ratify_string_free(sig);
        ratify_agent_free(a);
    }
}

/// Every call into a Rust signing function in the C crate sits inside a
/// `catch_signing` call, so no export can let a signer failure unwind into C.
#[test]
fn every_signing_call_goes_through_catch_signing() {
    const SIGNERS: &[&str] = &[
        "sign_both(",
        "issue_delegation(",
        "sign_challenge(",
        "sign_challenge_with_session_context(",
        "sign_challenge_with_stream(",
        "issue_verification_receipt(",
        "issue_revocation_list(",
        "issue_revocation_push(",
        "issue_witness_entry(",
        "issue_key_rotation_statement(",
        "sign_transaction_receipt_party(",
    ];
    let src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut calls = 0;
    let mut unguarded = Vec::new();
    for entry in fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") || code.starts_with("use ") {
                continue;
            }
            let calls_signer = SIGNERS.iter().any(|s| {
                code.match_indices(s).any(|(at, _)| {
                    at == 0 || !code.as_bytes()[at - 1].is_ascii_alphanumeric() && code.as_bytes()[at - 1] != b'_'
                })
            });
            if !calls_signer {
                continue;
            }
            calls += 1;
            let window = &lines[i.saturating_sub(5)..=i];
            if !window.iter().any(|l| l.contains("catch_signing(")) {
                unguarded.push(format!("{}:{}: {}", path.display(), i + 1, code));
            }
        }
    }
    assert!(calls >= 10, "found only {calls} signing calls; the scan is broken");
    assert!(unguarded.is_empty(), "signing calls outside catch_signing:\n{}", unguarded.join("\n"));
}
