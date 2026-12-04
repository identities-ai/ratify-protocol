//! "ed25519-acceptance.json" through the C ABI: `ratify_v2_verify_statement`
//! accepts exactly the cases marked valid (SPEC-v2 §2.2) and rejects the
//! rest with invalid_signature.

mod v2c_common;

use v2c_common::*;

#[test]
fn v2c_ed25519_acceptance_vectors() {
    let file = load("ed25519-acceptance.json");
    let cases = arr(&file["cases"]);
    assert!(!cases.is_empty());
    let mut failures = Vec::new();
    for c in &cases {
        let name = s(&c["name"]);
        let code = u(&c["object_type_code"]) as u32;
        let signable = b64(&c["signable_b64"]);
        if message(code, &signable).unwrap() != b64(&c["message_b64"]) {
            failures.push(format!("{name}: transcript M differs"));
            continue;
        }
        let key = key_struct(&c["public_key"]);
        let result = verify_statement(
            code,
            &signable,
            &b64(&c["signature"]["ed25519"]),
            &b64(&c["signature"]["ml_dsa_65"]),
            &key,
        );
        let want = if b(&c["valid"]) {
            "ok".to_string()
        } else {
            s(&c["expected_error_class"])
        };
        if class_of(&result) != want {
            failures.push(format!("{name}: got {}, want {want}", class_of(&result)));
        }
    }
    assert!(
        failures.is_empty(),
        "{} case(s) failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
