import Foundation
import RatifyProtocol

/// ed25519-acceptance.json through the public API: the typed statement
/// verifier accepts exactly the cases marked valid (SPEC-v2 §2.2) and
/// rejects the rest with invalid_signature (model:
/// sdks/rust/tests/v2_ed25519_acceptance.rs).
enum Ed25519AcceptanceRunner {
    static func run() throws {
        let file = "ed25519-acceptance.json"
        let cases = Corpus.load(file).arr("cases")
        let t = Tally(file)
        for c in cases {
            let name = c.s("name")
            let ty = ObjectType(rawValue: UInt16(c.int("object_type_code")))!
            let signable = c.b64("signable_b64")
            t.check("transcript", name, try Ratify.signingMessage(ty, signable: signable) == c.b64("message_b64"))
            let got = classOf {
                try Ratify.verifyStatement(ty, signable: signable, signature: hybridSignature(c.obj("signature")),
                                           publicKey: publicKey(c.obj("public_key")))
            }
            let want = c.bool("valid") ? "ok" : c.s("expected_error_class")
            t.check("verify", name, got == want, "got \(got), want \(want)")
        }
        t.finish([("transcript", cases.count), ("verify", cases.count)])
    }
}
