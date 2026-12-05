//! testvectors/v2/ed25519-acceptance.json: the typed statement verifier
//! accepts exactly the cases marked valid (SPEC-v2 §2.2) and rejects the
//! rest with invalid_signature.

use std::{fs, path::PathBuf};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use ratify_protocol::v2::{v2_signing_message, verify_v2_statement_code, V2ObjectType};
use ratify_protocol::{HybridPublicKey, HybridSignature};
use serde::Deserialize;

#[derive(Deserialize)]
struct File {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    object_type_code: u16,
    signable_b64: String,
    message_b64: String,
    public_key: HybridPublicKey,
    signature: HybridSignature,
    valid: bool,
    expected_error_class: Option<String>,
}

#[test]
fn v2_ed25519_acceptance_vectors() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../testvectors/v2/ed25519-acceptance.json");
    let file: File = serde_json::from_slice(&fs::read(path).expect("read ed25519-acceptance.json"))
        .expect("parse");
    assert!(!file.cases.is_empty());
    for c in &file.cases {
        let signable = STANDARD.decode(&c.signable_b64).unwrap();
        let object_type = V2ObjectType::from_code(c.object_type_code).expect("registered code");
        assert_eq!(
            v2_signing_message(object_type, &signable),
            STANDARD.decode(&c.message_b64).unwrap(),
            "{}: M",
            c.name
        );
        let result =
            verify_v2_statement_code(c.object_type_code, &signable, &c.signature, &c.public_key);
        match (&result, c.valid) {
            (Ok(()), true) => {}
            (Err(e), false) => assert_eq!(
                Some(e.class.as_str()),
                c.expected_error_class.as_deref(),
                "{}: {e:?}",
                c.name
            ),
            _ => panic!("{}: valid={} got {result:?}", c.name, c.valid),
        }
    }
}
