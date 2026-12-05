package com.ratifyprotocol

/**
 * ed25519-acceptance.json through the public API: the typed statement
 * verifier accepts exactly the cases marked valid (SPEC-v2 §2.2) and rejects
 * the rest with invalid_signature (model:
 * sdks/rust/tests/v2_ed25519_acceptance.rs).
 */
object Ed25519AcceptanceVectors {
    fun run() {
        val file = "ed25519-acceptance.json"
        val cases = Corpus.load(file).arr("cases")
        val t = Tally(file)
        for (c in cases) {
            val name = c.getString("name")
            val ty = ObjectType.fromCode(c.getInt("object_type_code").toUShort())!!
            val signable = c.b64("signable_b64")
            t.check("transcript", name, signingMessage(ty, signable).contentEquals(c.b64("message_b64")))
            val got = classOf {
                verifyStatement(ty, signable, signatureOf(c.getJSONObject("signature")), publicKeyOf(c.getJSONObject("public_key")))
            }
            val want = if (c.getBoolean("valid")) "ok" else c.getString("expected_error_class")
            t.check("verify", name, got == want) { "got $got, want $want" }
        }
        t.finish(listOf("transcript" to cases.size, "verify" to cases.size))
    }
}
