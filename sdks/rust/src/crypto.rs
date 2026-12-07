//! Ratify Protocol v1 — hybrid (Ed25519 + ML-DSA-65) crypto primitives.
//!
//! Uses:
//!   - `ed25519-dalek` — audited Ed25519, pure Rust.
//!   - `fips204` — pure-Rust ML-DSA-65 (FIPS 204), no_std compatible.
//!
//! Every sign produces BOTH component signatures. Every verify checks BOTH;
//! either failure fails the whole signature.

#[cfg(not(feature = "std"))]
use alloc::{format, string::String, string::ToString, vec::Vec};

use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer as MlSigner, Verifier as MlVerifier};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::canonical::{
    check_integer_domain, encode_bytes_b64, encode_constraints, encode_hybrid_pub_key, encode_i32, encode_i64,
    encode_str, encode_str_array,
};
use crate::crypto_v2::{validate_ed_public_key, validate_ed_signature};
use crate::resource_path::{validate_constraint_params, validate_resource_constraints};
use crate::types::{
    DelegationCert, HybridPrivateKey, HybridPublicKey, HybridSignature, KeyRotationStatement,
    ProofBundle, ReceiptPartySignature, RevocationList, RevocationPush, SessionToken,
    TransactionReceipt, VerifyResult, WitnessEntry, MAX_CONSTRAINTS_PER_CERT, MAX_SCOPES_PER_CERT,
    MAX_SCOPE_LENGTH_BYTES,
};
#[cfg(feature = "std")]
use crate::types::{AgentIdentity, HumanRoot, MAX_AGENT_NAME_LENGTH_BYTES};

type HmacSha256 = Hmac<Sha256>;

// ----------------------------------------------------------------------
// ID derivation
// ----------------------------------------------------------------------

/// `hex(SHA-256(ed25519_pub || ml_dsa_65_pub)[:16])`.
pub fn derive_id(pub_key: &HybridPublicKey) -> String {
    let mut hasher = Sha256::new();
    hasher.update(&pub_key.ed25519);
    hasher.update(&pub_key.ml_dsa_65);
    let digest = hasher.finalize();
    hex::encode(&digest[..16])
}

// ----------------------------------------------------------------------
// Keypair generation
// ----------------------------------------------------------------------

/// Fresh hybrid keypair from OS randomness. Two independent seeds.
pub fn generate_hybrid_keypair() -> (HybridPublicKey, HybridPrivateKey) {
    use rand_core::OsRng;
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    use rand_core::RngCore;
    OsRng.fill_bytes(seed.as_mut());
    let ed_sk = SigningKey::from_bytes(&seed);
    let ed_pk = ed_sk.verifying_key();

    let (ml_pk, ml_sk) = ml_dsa_65::try_keygen().expect("ML-DSA-65 keygen");
    let ml_sk_bytes = zeroize::Zeroizing::new(ml_sk.into_bytes());

    (
        HybridPublicKey {
            ed25519: ed_pk.to_bytes().to_vec(),
            ml_dsa_65: ml_pk.into_bytes().to_vec(),
        },
        HybridPrivateKey::from_components(seed.to_vec(), ml_sk_bytes.to_vec()),
    )
}

/// Deterministic hybrid keypair from two 32-byte seeds (`docs/SDKS.md` §4).
///
/// `ed_seed` is the Ed25519 private-key seed. `ml_seed` is the ML-DSA-65
/// keygen seed xi of FIPS 204 Algorithm 1, expanded exactly as
/// `key_gen_internal` expands it: `fips204` draws xi as the first 32 bytes it
/// takes from the supplied RNG, so an RNG that yields the seed once and then
/// refuses reproduces seed-based keygen without reaching into crate internals.
///
/// Byte-identical to the Go reference `HybridKeypairFromSeeds`, which is what
/// the cross-SDK fixtures are generated against.
///
/// Both seeds are key material: draw them from a CSPRNG and store them with the
/// same protection you would give a private key. Reusing a seed reproduces the
/// identity, which is the point, and also the risk.
pub fn hybrid_keypair_from_seeds(
    ed_seed: &[u8; 32],
    ml_seed: &[u8; 32],
) -> (HybridPublicKey, HybridPrivateKey) {
    let ed_sk = SigningKey::from_bytes(ed_seed);
    let ed_pk = ed_sk.verifying_key();

    let mut rng = SeedOnceRng::new(ml_seed);
    let (ml_pk, ml_sk) =
        ml_dsa_65::try_keygen_with_rng(&mut rng).expect("ML-DSA-65 keygen from seed");

    let ml_sk_bytes = zeroize::Zeroizing::new(ml_sk.into_bytes());

    (
        HybridPublicKey {
            ed25519: ed_pk.to_bytes().to_vec(),
            ml_dsa_65: ml_pk.into_bytes().to_vec(),
        },
        HybridPrivateKey::from_components(ed_seed.to_vec(), ml_sk_bytes.to_vec()),
    )
}

/// An RNG that yields exactly one 32-byte seed and then fails.
///
/// FIPS 204 KeyGen consumes precisely 32 bytes of randomness as xi. Failing
/// every later request is deliberate: if a future `fips204` release draws more
/// than xi, this panics loudly at the call above rather than silently producing
/// a keypair that no longer matches the other SDKs.
struct SeedOnceRng {
    seed: [u8; 32],
    used: bool,
}

impl SeedOnceRng {
    fn new(seed: &[u8; 32]) -> Self {
        Self { seed: *seed, used: false }
    }
}

impl Drop for SeedOnceRng {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.seed.zeroize();
    }
}

impl rand_core::RngCore for SeedOnceRng {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.try_fill_bytes(dest).expect("SeedOnceRng exhausted")
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        if self.used || dest.len() != 32 {
            // A code-based error rather than a boxed one: this crate builds for
            // no_std, where rand_core::Error::new is unavailable.
            return Err(rand_core::Error::from(
                core::num::NonZeroU32::new(rand_core::Error::CUSTOM_START)
                    .expect("CUSTOM_START is non-zero"),
            ));
        }
        dest.copy_from_slice(&self.seed);
        self.used = true;
        Ok(())
    }
}

impl rand_core::CryptoRng for SeedOnceRng {}

/// Generate a fresh HumanRoot (public + private).
///
/// Only available with the `std` feature (uses `SystemTime::now()` for
/// `created_at`). In no_std environments, build the struct directly and
/// supply your own timestamp.
#[cfg(feature = "std")]
pub fn generate_human_root() -> (HumanRoot, HybridPrivateKey) {
    let (pub_key, priv_key) = generate_hybrid_keypair();
    let id = derive_id(&pub_key);
    (
        HumanRoot {
            id,
            public_key: pub_key,
            created_at: now_unix(),
            anchors: None,
        },
        priv_key,
    )
}

/// Generate a fresh AgentIdentity.
///
/// Only available with the `std` feature (uses `SystemTime::now()` for
/// `created_at`). In no_std environments, build the struct directly and
/// supply your own timestamp.
/// The `name` is bounded by [`MAX_AGENT_NAME_LENGTH_BYTES`] (UTF-8 bytes,
/// SPEC §5.1); an over-long name is rejected.
#[cfg(feature = "std")]
pub fn generate_agent(
    name: &str,
    agent_type: &str,
) -> Result<(AgentIdentity, HybridPrivateKey), String> {
    if name.len() > MAX_AGENT_NAME_LENGTH_BYTES {
        return Err(format!(
            "agent name is {} bytes, exceeding MAX_AGENT_NAME_LENGTH_BYTES ({})",
            name.len(),
            MAX_AGENT_NAME_LENGTH_BYTES
        ));
    }
    let (pub_key, priv_key) = generate_hybrid_keypair();
    let id = derive_id(&pub_key);
    Ok((
        AgentIdentity {
            id,
            public_key: pub_key,
            name: name.to_string(),
            agent_type: agent_type.to_string(),
            created_at: now_unix(),
        },
        priv_key,
    ))
}

/// Current time as Unix seconds. Only available with the `std` feature.
#[cfg(feature = "std")]
fn now_unix() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

// ----------------------------------------------------------------------
// Canonical signing bytes — MUST match Go reference byte-for-byte.
// ----------------------------------------------------------------------

/// Canonical bytes signed to produce DelegationCert.signature.
///
/// `constraints` is always serialized — as `[]` when empty — so canonical
/// bytes are deterministic across issuers and cross-SDK.
/// Keys in lex order: cert_id, constraints, expires_at, issued_at, issuer_id,
/// issuer_pub_key, scope, subject_id, subject_pub_key, version.
///
/// Fails, as Go does, when a constraint bound or timestamp would be written
/// as an integer beyond the safe-integer range (SPEC §6.2).
pub fn delegation_sign_bytes(cert: &DelegationCert) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    out.push('{');
    out.push_str("\"cert_id\":");  encode_str(&cert.cert_id, &mut out);
    out.push_str(",\"constraints\":");  encode_constraints(&cert.constraints, &mut out);
    out.push_str(",\"expires_at\":");  encode_i64(cert.expires_at, &mut out);
    out.push_str(",\"issued_at\":");   encode_i64(cert.issued_at, &mut out);
    out.push_str(",\"issuer_id\":");   encode_str(&cert.issuer_id, &mut out);
    out.push_str(",\"issuer_pub_key\":");  encode_hybrid_pub_key(&cert.issuer_pub_key, &mut out);
    out.push_str(",\"scope\":");       encode_str_array(&cert.scope, &mut out);
    out.push_str(",\"subject_id\":");  encode_str(&cert.subject_id, &mut out);
    out.push_str(",\"subject_pub_key\":");  encode_hybrid_pub_key(&cert.subject_pub_key, &mut out);
    out.push_str(",\"version\":");     encode_i32(cert.version, &mut out);
    out.push('}');
    check_integer_domain(&out)?;
    Ok(out.into_bytes())
}

/// Canonical bytes signed to produce ProofBundle.challenge_sig.
///
/// NOT JSON. Raw binary: challenge || big-endian uint64(ts).
pub fn challenge_sign_bytes(challenge: &[u8], ts: i64) -> Vec<u8> {
    challenge_sign_bytes_with_stream(challenge, ts, &[], &[], 0)
}

/// v1.1 session-bound challenge signable bytes:
/// challenge || big-endian uint64(ts) || session_context.
pub fn challenge_sign_bytes_with_session_context(
    challenge: &[u8],
    ts: i64,
    session_context: &[u8],
) -> Vec<u8> {
    challenge_sign_bytes_with_stream(challenge, ts, session_context, &[], 0)
}

/// v1.1 stream-bound challenge signable bytes. Layout:
/// `challenge || big-endian uint64(ts) || [session_context] || stream_id || big-endian int64(stream_seq)`.
///
/// `session_context` may be empty or 32 bytes; `stream_id` may be empty (no
/// stream binding) or 32 bytes. When `stream_id` is empty, `stream_seq` is
/// ignored.
pub fn challenge_sign_bytes_with_stream(
    challenge: &[u8],
    ts: i64,
    session_context: &[u8],
    stream_id: &[u8],
    stream_seq: i64,
) -> Vec<u8> {
    let stream_len = if stream_id.is_empty() {
        0
    } else {
        stream_id.len() + 8
    };
    let mut out = Vec::with_capacity(challenge.len() + 8 + session_context.len() + stream_len);
    out.extend_from_slice(challenge);
    out.extend_from_slice(&(ts as u64).to_be_bytes());
    out.extend_from_slice(session_context);
    if !stream_id.is_empty() {
        out.extend_from_slice(stream_id);
        out.extend_from_slice(&(stream_seq as u64).to_be_bytes());
    }
    out
}

/// Canonical bytes signed to produce RevocationList.signature.
/// Keys: issuer_id, revoked_certs, updated_at.
pub fn revocation_sign_bytes(list: &RevocationList) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    out.push('{');
    out.push_str("\"issuer_id\":");    encode_str(&list.issuer_id, &mut out);
    out.push_str(",\"revoked_certs\":");  encode_str_array(&list.revoked_certs, &mut out);
    out.push_str(",\"updated_at\":");  encode_i64(list.updated_at, &mut out);
    out.push('}');
    check_integer_domain(&out)?;
    Ok(out.into_bytes())
}

/// Canonical bytes signed by both old and new keys in KeyRotationStatement.
/// Keys: new_id, new_pub_key, old_id, old_pub_key, reason, rotated_at, version.
pub fn key_rotation_sign_bytes(stmt: &KeyRotationStatement) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    out.push('{');
    out.push_str("\"new_id\":");      encode_str(&stmt.new_id, &mut out);
    out.push_str(",\"new_pub_key\":"); encode_hybrid_pub_key(&stmt.new_pub_key, &mut out);
    out.push_str(",\"old_id\":");      encode_str(&stmt.old_id, &mut out);
    out.push_str(",\"old_pub_key\":"); encode_hybrid_pub_key(&stmt.old_pub_key, &mut out);
    out.push_str(",\"reason\":");     encode_str(&stmt.reason, &mut out);
    out.push_str(",\"rotated_at\":"); encode_i64(stmt.rotated_at, &mut out);
    out.push_str(",\"version\":");    encode_i32(stmt.version, &mut out);
    out.push('}');
    check_integer_domain(&out)?;
    Ok(out.into_bytes())
}

// ----------------------------------------------------------------------
// Hybrid sign / verify
// ----------------------------------------------------------------------

/// RFC 8032 Ed25519 signing. In this crate's unit tests only, the output can
/// be replaced with the one the acceptance algorithm rejects (an identity
/// nonce point), which no key can practically be made to produce.
pub(crate) fn rfc8032_sign(key: &SigningKey, msg: &[u8]) -> [u8; 64] {
    #[cfg(all(test, feature = "std"))]
    if let Some(sign) = test_hooks::ED25519_SIGN.with(|hook| hook.get()) {
        return sign(key, msg);
    }
    key.sign(msg).to_bytes()
}

#[cfg(all(test, feature = "std"))]
pub(crate) mod test_hooks {
    use ed25519_dalek::SigningKey;
    use std::cell::Cell;

    pub(crate) type Sign = fn(&SigningKey, &[u8]) -> [u8; 64];

    std::thread_local! {
        pub(crate) static ED25519_SIGN: Cell<Option<Sign>> = const { Cell::new(None) };
    }
}

/// The Ed25519 acceptance algorithm of SPEC §8.2.1, the same algorithm as
/// SPEC-v2 §2.2: canonical non-identity prime-order A and R and canonical S
/// (the v2 checks), then the cofactorless equation (`verify_strict`).
pub(crate) fn ed25519_verify_strict(public_key: &[u8], msg: &[u8], sig: &[u8]) -> Result<(), String> {
    let invalid = |_| "Ed25519 signature invalid".to_string();
    validate_ed_public_key(public_key).map_err(invalid)?;
    validate_ed_signature(sig).map_err(invalid)?;
    let key_bytes: [u8; 32] = public_key.try_into().map_err(|_| "Ed25519 signature invalid".to_string())?;
    let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| "Ed25519 public key invalid".to_string())?;
    let signature = EdSignature::from_slice(sig).map_err(|_| "Ed25519 signature invalid".to_string())?;
    key.verify_strict(msg, &signature)
        .map_err(|_| "Ed25519 signature invalid".to_string())
}

/// The signer-output rule (SPEC §8.1, SPEC-v2 §2.2): an RFC 8032 output is
/// emitted only if the acceptance algorithm accepts it under the signer's own
/// key. For a correctly derived key the only rejected output has the
/// identity as its nonce point (about 2^-252 per signing input).
pub(crate) fn check_ed25519_signer_output(key: &SigningKey, msg: &[u8], sig: &[u8; 64]) -> Result<(), String> {
    ed25519_verify_strict(key.verifying_key().as_bytes(), msg, sig).map_err(|_| {
        "Ed25519 signing produced a signature outside the acceptance algorithm; nothing was signed".to_string()
    })
}

/// Produce a hybrid signature. Both components over identical `msg`.
///
/// # Panics
///
/// Panics, emitting nothing, if RFC 8032 signing yields an Ed25519
/// component the acceptance algorithm rejects (SPEC §8.1): an identity nonce
/// point, about 2^-252 per signing input.
pub fn sign_both(msg: &[u8], priv_key: &HybridPrivateKey) -> HybridSignature {
    let mut ed_seed = zeroize::Zeroizing::new([0u8; 32]);
    ed_seed.copy_from_slice(&priv_key.ed25519()[..32]);
    let ed_sk = SigningKey::from_bytes(&ed_seed);
    let ed_sig = rfc8032_sign(&ed_sk, msg);
    if let Err(e) = check_ed25519_signer_output(&ed_sk, msg, &ed_sig) {
        panic!("{e}");
    }

    let mut ml_sk_bytes = zeroize::Zeroizing::new([0u8; ml_dsa_65::SK_LEN]);
    ml_sk_bytes.copy_from_slice(priv_key.ml_dsa_65());
    let ml_sk = ml_dsa_65::PrivateKey::try_from_bytes(*ml_sk_bytes)
        .expect("ML-DSA-65 secret key malformed");
    let ml_sig = ml_sk.try_sign(msg, &[]).expect("ML-DSA-65 sign");

    HybridSignature {
        ed25519: ed_sig.to_vec(),
        ml_dsa_65: ml_sig.to_vec(),
    }
}

/// Verify both components. Returns Ok iff both verify; Err with diagnostic.
/// The Ed25519 component must pass the acceptance algorithm (SPEC §8.2.1).
pub fn verify_both(
    msg: &[u8],
    sig: &HybridSignature,
    pub_key: &HybridPublicKey,
) -> Result<(), String> {
    if pub_key.ed25519.len() != 32 {
        return Err(format!(
            "Ed25519 public key wrong length: {}",
            pub_key.ed25519.len()
        ));
    }
    if pub_key.ml_dsa_65.len() != 1952 {
        return Err(format!(
            "ML-DSA-65 public key wrong length: {}",
            pub_key.ml_dsa_65.len()
        ));
    }
    if sig.ed25519.len() != 64 {
        return Err(format!(
            "Ed25519 signature wrong length: {}",
            sig.ed25519.len()
        ));
    }
    if sig.ml_dsa_65.len() != 3309 {
        return Err(format!(
            "ML-DSA-65 signature wrong length: {}",
            sig.ml_dsa_65.len()
        ));
    }

    ed25519_verify_strict(&pub_key.ed25519, msg, &sig.ed25519)?;

    let mut ml_pk_bytes = [0u8; ml_dsa_65::PK_LEN];
    ml_pk_bytes.copy_from_slice(&pub_key.ml_dsa_65);
    let ml_pk = ml_dsa_65::PublicKey::try_from_bytes(ml_pk_bytes)
        .map_err(|_| "ML-DSA-65 public key malformed".to_string())?;
    let mut ml_sig_bytes = [0u8; ml_dsa_65::SIG_LEN];
    ml_sig_bytes.copy_from_slice(&sig.ml_dsa_65);
    if !ml_pk.verify(msg, &ml_sig_bytes, &[]) {
        return Err("ML-DSA-65 signature invalid".to_string());
    }

    Ok(())
}

// ----------------------------------------------------------------------
// High-level sign/verify helpers
// ----------------------------------------------------------------------

/// Sign a delegation cert after enforcing issuance hygiene (SPEC §5.7.1,
/// §5.7.3, §5.1): jointly unsatisfiable resource-constraint sets, malformed
/// `resource_path` fields, params on canonical types, params values outside
/// the restricted model, and the per-cert count/length bounds are all
/// rejected. Decoders deliberately do NOT enforce this — wire compatibility
/// is not conditioned on issuance hygiene; verification fails such certs
/// closed. There is intentionally no public unchecked-issuer API.
pub fn issue_delegation(
    cert: &mut DelegationCert,
    issuer_priv: &HybridPrivateKey,
) -> Result<(), String> {
    validate_resource_constraints(&cert.constraints)
        .map_err(|e| format!("issuing delegation: {}", e))?;
    for (i, c) in cert.constraints.iter().enumerate() {
        validate_constraint_params(c)
            .map_err(|e| format!("issuing delegation: constraint[{}]: {}", i, e))?;
    }
    if cert.scope.len() > MAX_SCOPES_PER_CERT {
        return Err(format!(
            "issuing delegation: {} scopes exceeds MAX_SCOPES_PER_CERT ({})",
            cert.scope.len(),
            MAX_SCOPES_PER_CERT
        ));
    }
    if cert.constraints.len() > MAX_CONSTRAINTS_PER_CERT {
        return Err(format!(
            "issuing delegation: {} constraints exceeds MAX_CONSTRAINTS_PER_CERT ({})",
            cert.constraints.len(),
            MAX_CONSTRAINTS_PER_CERT
        ));
    }
    for s in &cert.scope {
        if s.len() > MAX_SCOPE_LENGTH_BYTES {
            return Err(format!(
                "issuing delegation: scope \"{}\" is {} bytes, exceeding MAX_SCOPE_LENGTH_BYTES ({})",
                s,
                s.len(),
                MAX_SCOPE_LENGTH_BYTES
            ));
        }
    }
    let data = delegation_sign_bytes(cert)
        .map_err(|e| format!("serializing delegation for signing: {}", e))?;
    cert.signature = sign_both(&data, issuer_priv);
    Ok(())
}

pub fn verify_delegation_signature(cert: &DelegationCert) -> bool {
    verify_delegation_signature_e(cert).is_ok()
}

pub fn verify_delegation_signature_e(cert: &DelegationCert) -> Result<(), String> {
    // A cert with no canonical bytes fails the signature check, as in Go.
    let data = delegation_sign_bytes(cert)
        .map_err(|e| format!("serializing delegation for verification: {}", e))?;
    verify_both(
        &data,
        &cert.signature,
        &cert.issuer_pub_key,
    )
}

pub fn sign_challenge(challenge: &[u8], ts: i64, agent_priv: &HybridPrivateKey) -> HybridSignature {
    sign_challenge_with_session_context(challenge, ts, &[], agent_priv)
}

pub fn sign_challenge_with_session_context(
    challenge: &[u8],
    ts: i64,
    session_context: &[u8],
    agent_priv: &HybridPrivateKey,
) -> HybridSignature {
    assert!(
        session_context.is_empty() || session_context.len() == 32,
        "session_context must be 32 bytes"
    );
    sign_both(
        &challenge_sign_bytes_with_session_context(challenge, ts, session_context),
        agent_priv,
    )
}

pub fn sign_challenge_with_stream(
    challenge: &[u8],
    ts: i64,
    session_context: &[u8],
    stream_id: &[u8],
    stream_seq: i64,
    agent_priv: &HybridPrivateKey,
) -> HybridSignature {
    assert!(
        session_context.is_empty() || session_context.len() == 32,
        "session_context must be 32 bytes"
    );
    assert_eq!(stream_id.len(), 32, "stream_id must be 32 bytes");
    assert!(stream_seq >= 1, "stream_seq must be >=1");
    sign_both(
        &challenge_sign_bytes_with_stream(challenge, ts, session_context, stream_id, stream_seq),
        agent_priv,
    )
}

pub fn verify_challenge_signature(
    challenge: &[u8],
    ts: i64,
    sig: &HybridSignature,
    agent_pub: &HybridPublicKey,
) -> Result<(), String> {
    verify_challenge_signature_with_stream(challenge, ts, &[], &[], 0, sig, agent_pub)
}

pub fn verify_challenge_signature_with_session_context(
    challenge: &[u8],
    ts: i64,
    session_context: &[u8],
    sig: &HybridSignature,
    agent_pub: &HybridPublicKey,
) -> Result<(), String> {
    verify_challenge_signature_with_stream(challenge, ts, session_context, &[], 0, sig, agent_pub)
}

pub fn verify_challenge_signature_with_stream(
    challenge: &[u8],
    ts: i64,
    session_context: &[u8],
    stream_id: &[u8],
    stream_seq: i64,
    sig: &HybridSignature,
    agent_pub: &HybridPublicKey,
) -> Result<(), String> {
    if !session_context.is_empty() && session_context.len() != 32 {
        return Err(format!(
            "session_context must be 32 bytes, got {}",
            session_context.len()
        ));
    }
    if !stream_id.is_empty() && stream_id.len() != 32 {
        return Err(format!(
            "stream_id must be 32 bytes, got {}",
            stream_id.len()
        ));
    }
    if !stream_id.is_empty() && stream_seq < 1 {
        return Err(format!("stream_seq must be >=1, got {}", stream_seq));
    }
    verify_both(
        &challenge_sign_bytes_with_stream(challenge, ts, session_context, stream_id, stream_seq),
        sig,
        agent_pub,
    )
}

pub fn issue_revocation_list(
    list: &mut RevocationList,
    issuer_priv: &HybridPrivateKey,
) -> Result<(), String> {
    let data = revocation_sign_bytes(list)
        .map_err(|e| format!("serializing revocation list for signing: {}", e))?;
    list.signature = sign_both(&data, issuer_priv);
    Ok(())
}

pub fn verify_revocation_list(list: &RevocationList, issuer_pub: &HybridPublicKey) -> bool {
    revocation_sign_bytes(list)
        .is_ok_and(|data| verify_both(&data, &list.signature, issuer_pub).is_ok())
}

/// Canonical bytes signed to produce RevocationPush.signature.
/// Keys: entries, issuer_id, pushed_at, seq_no.
pub fn revocation_push_sign_bytes(push: &RevocationPush) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    out.push('{');
    out.push_str("\"entries\":");    encode_str_array(&push.entries, &mut out);
    out.push_str(",\"issuer_id\":"); encode_str(&push.issuer_id, &mut out);
    out.push_str(",\"pushed_at\":"); encode_i64(push.pushed_at, &mut out);
    out.push_str(",\"seq_no\":");   encode_i64(push.seq_no, &mut out);
    out.push('}');
    check_integer_domain(&out)?;
    Ok(out.into_bytes())
}

pub fn issue_revocation_push(
    push: &mut RevocationPush,
    issuer_priv: &HybridPrivateKey,
) -> Result<(), String> {
    let data = revocation_push_sign_bytes(push)
        .map_err(|e| format!("serializing revocation push for signing: {}", e))?;
    push.signature = sign_both(&data, issuer_priv);
    Ok(())
}

pub fn verify_revocation_push(push: &RevocationPush, issuer_pub: &HybridPublicKey) -> bool {
    revocation_push_sign_bytes(push)
        .is_ok_and(|data| verify_both(&data, &push.signature, issuer_pub).is_ok())
}

/// Canonical bytes signed to produce WitnessEntry.signature.
/// Keys: entry_data, prev_hash, timestamp, witness_id.
pub fn witness_entry_sign_bytes(entry: &WitnessEntry) -> Result<Vec<u8>, String> {
    let mut out = String::new();
    out.push('{');
    out.push_str("\"entry_data\":"); encode_bytes_b64(&entry.entry_data, &mut out);
    out.push_str(",\"prev_hash\":"); encode_bytes_b64(&entry.prev_hash, &mut out);
    out.push_str(",\"timestamp\":"); encode_i64(entry.timestamp, &mut out);
    out.push_str(",\"witness_id\":"); encode_str(&entry.witness_id, &mut out);
    out.push('}');
    check_integer_domain(&out)?;
    Ok(out.into_bytes())
}

pub fn issue_witness_entry(
    entry: &mut WitnessEntry,
    witness_priv: &HybridPrivateKey,
) -> Result<(), String> {
    let data = witness_entry_sign_bytes(entry)
        .map_err(|e| format!("serializing witness entry for signing: {}", e))?;
    entry.signature = sign_both(&data, witness_priv);
    Ok(())
}

pub fn verify_witness_entry(entry: &WitnessEntry, witness_pub: &HybridPublicKey) -> bool {
    witness_entry_sign_bytes(entry)
        .is_ok_and(|data| verify_both(&data, &entry.signature, witness_pub).is_ok())
}

pub fn issue_key_rotation_statement(
    stmt: &mut KeyRotationStatement,
    old_priv: &HybridPrivateKey,
    new_priv: &HybridPrivateKey,
) -> Result<(), String> {
    let bytes = key_rotation_sign_bytes(stmt)
        .map_err(|e| format!("serializing key rotation for signing: {}", e))?;
    let signature_old = sign_both(&bytes, old_priv);
    let signature_new = sign_both(&bytes, new_priv);
    stmt.signature_old = signature_old;
    stmt.signature_new = signature_new;
    Ok(())
}

pub fn verify_key_rotation_statement(stmt: &KeyRotationStatement) -> Result<(), String> {
    if stmt.version != 1 {
        return Err(format!(
            "version_mismatch: unsupported version {}",
            stmt.version
        ));
    }
    if stmt.old_id != derive_id(&stmt.old_pub_key) {
        return Err("old_id does not match old_pub_key".to_string());
    }
    if stmt.new_id != derive_id(&stmt.new_pub_key) {
        return Err("new_id does not match new_pub_key".to_string());
    }
    if stmt.old_id == stmt.new_id {
        return Err("old_id and new_id must differ".to_string());
    }
    if !is_key_rotation_reason_known(&stmt.reason) {
        return Err(format!("unknown key rotation reason: {}", stmt.reason));
    }
    let bytes = key_rotation_sign_bytes(stmt)
        .map_err(|e| format!("serializing key rotation for verification: {}", e))?;
    verify_both(&bytes, &stmt.signature_old, &stmt.old_pub_key)
        .map_err(|e| format!("old signature invalid: {}", e))?;
    verify_both(&bytes, &stmt.signature_new, &stmt.new_pub_key)
        .map_err(|e| format!("new signature invalid: {}", e))?;
    Ok(())
}

fn is_key_rotation_reason_known(reason: &str) -> bool {
    matches!(
        reason,
        "routine" | "compromise_suspected" | "device_lost" | "recovery" | "other"
    )
}

/// 32 cryptographically random bytes from OS RNG.
pub fn generate_challenge() -> Vec<u8> {
    use rand_core::{OsRng, RngCore};
    let mut b = [0u8; 32];
    OsRng.fill_bytes(&mut b);
    b.to_vec()
}

// ----------------------------------------------------------------------
// v1.1 transaction receipts
// ----------------------------------------------------------------------

/// Canonical bytes that every party signs to bind a TransactionReceipt.
/// Parties are sorted lex by party_id; party object keys: agent_id,
/// agent_pub_key, party_id, role.
/// Outer keys: created_at, parties, terms_canonical_json, terms_schema_uri,
/// transaction_id, version.
pub fn transaction_receipt_sign_bytes(receipt: &TransactionReceipt) -> Result<Vec<u8>, String> {
    // Sort parties by party_id (lex).
    let mut sorted_parties: Vec<&crate::types::ReceiptParty> = receipt.parties.iter().collect();
    sorted_parties.sort_by(|a, b| a.party_id.cmp(&b.party_id));

    let mut out = String::new();
    out.push('{');
    out.push_str("\"created_at\":"); encode_i64(receipt.created_at, &mut out);
    out.push_str(",\"parties\":[");
    for (i, p) in sorted_parties.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('{');
        out.push_str("\"agent_id\":"); encode_str(&p.agent_id, &mut out);
        out.push_str(",\"agent_pub_key\":"); encode_hybrid_pub_key(&p.agent_pub_key, &mut out);
        out.push_str(",\"party_id\":"); encode_str(&p.party_id, &mut out);
        out.push_str(",\"role\":"); encode_str(&p.role, &mut out);
        out.push('}');
    }
    out.push(']');
    out.push_str(",\"terms_canonical_json\":"); encode_bytes_b64(&receipt.terms_canonical_json, &mut out);
    out.push_str(",\"terms_schema_uri\":"); encode_str(&receipt.terms_schema_uri, &mut out);
    out.push_str(",\"transaction_id\":"); encode_str(&receipt.transaction_id, &mut out);
    out.push_str(",\"version\":"); encode_i32(receipt.version, &mut out);
    out.push('}');
    check_integer_domain(&out)?;
    Ok(out.into_bytes())
}

/// Produce a party's hybrid signature over the receipt's canonical signable.
pub fn sign_transaction_receipt_party(
    receipt: &TransactionReceipt,
    party_id: &str,
    agent_priv: &HybridPrivateKey,
) -> Result<ReceiptPartySignature, String> {
    let data = transaction_receipt_sign_bytes(receipt)
        .map_err(|e| format!("serializing receipt for signing: {}", e))?;
    let sig = sign_both(&data, agent_priv);
    Ok(ReceiptPartySignature {
        party_id: party_id.to_string(),
        signature: sig,
    })
}

// ----------------------------------------------------------------------
// v1.1 session cert cache (ROADMAP 2.3)
// ----------------------------------------------------------------------

/// 32-byte SHA-256 of the concatenated delegation_sign_bytes of each cert.
/// Used as a stable chain identity inside SessionToken — a cert rotation
/// changes chain_hash, invalidating every token issued against the old chain.
/// Fails, as Go's ChainHash does, when a cert has no canonical bytes.
pub fn chain_hash(chain: &[DelegationCert]) -> Result<Vec<u8>, String> {
    let mut hasher = Sha256::new();
    for (i, cert) in chain.iter().enumerate() {
        hasher.update(delegation_sign_bytes(cert).map_err(|e| format!("cert {}: {}", i, e))?);
    }
    Ok(hasher.finalize().to_vec())
}

/// Canonical MAC-input bytes for a SessionToken. The MAC itself is excluded
/// from the signable (a MAC cannot cover itself).
/// Keys: agent_id, agent_pub_key, chain_hash, granted_scope, human_id,
/// issued_at, session_id, valid_until, version.
pub fn session_token_sign_bytes(token: &SessionToken) -> Result<Vec<u8>, String> {
    let mut scope = token.granted_scope.clone();
    scope.sort();
    let mut out = String::new();
    out.push('{');
    out.push_str("\"agent_id\":");     encode_str(&token.agent_id, &mut out);
    out.push_str(",\"agent_pub_key\":"); encode_hybrid_pub_key(&token.agent_pub_key, &mut out);
    out.push_str(",\"chain_hash\":");  encode_bytes_b64(&token.chain_hash, &mut out);
    out.push_str(",\"granted_scope\":"); encode_str_array(&scope, &mut out);
    out.push_str(",\"human_id\":");    encode_str(&token.human_id, &mut out);
    out.push_str(",\"issued_at\":");   encode_i64(token.issued_at, &mut out);
    out.push_str(",\"session_id\":");  encode_str(&token.session_id, &mut out);
    out.push_str(",\"valid_until\":"); encode_i64(token.valid_until, &mut out);
    out.push_str(",\"version\":");     encode_i32(token.version, &mut out);
    out.push('}');
    check_integer_domain(&out)?;
    Ok(out.into_bytes())
}

/// Issue a SessionToken from a previously verified bundle's result. Callers
/// MUST only invoke this after verify_bundle returned valid=true.
pub fn issue_session_token(
    bundle: &ProofBundle,
    result: &VerifyResult,
    session_id: &str,
    issued_at: i64,
    valid_until: i64,
    session_secret: &[u8],
) -> Result<SessionToken, String> {
    if session_secret.is_empty() {
        return Err("session_secret must not be empty".to_string());
    }
    if session_id.is_empty() {
        return Err("session_id must not be empty".to_string());
    }
    if valid_until <= issued_at {
        return Err("valid_until must be strictly after issued_at".to_string());
    }
    let mut scope = result.granted_scope.clone();
    scope.sort();
    let mut token = SessionToken {
        version: 1,
        session_id: session_id.to_string(),
        agent_id: result.agent_id.clone(),
        agent_pub_key: bundle.agent_pub_key.clone(),
        human_id: result.human_id.clone(),
        granted_scope: scope,
        issued_at,
        valid_until,
        chain_hash: chain_hash(&bundle.delegations)?,
        mac: Vec::new(),
    };
    let signable = session_token_sign_bytes(&token)
        .map_err(|e| format!("serializing session token for MAC: {}", e))?;
    let mut mac =
        HmacSha256::new_from_slice(session_secret).map_err(|e| format!("init HMAC: {}", e))?;
    mac.update(&signable);
    token.mac = mac.finalize().into_bytes().to_vec();
    Ok(token)
}

/// Check a SessionToken's HMAC against session_secret and its validity
/// window against `now` (unix seconds). Returns Ok on success.
pub fn verify_session_token_e(
    token: &SessionToken,
    session_secret: &[u8],
    now: i64,
) -> Result<(), String> {
    if session_secret.is_empty() {
        return Err("session_secret must not be empty".to_string());
    }
    if token.version != 1 {
        return Err(format!(
            "version_mismatch: unsupported version {}",
            token.version
        ));
    }
    if token.chain_hash.len() != 32 {
        return Err(format!(
            "chain_hash must be 32 bytes, got {}",
            token.chain_hash.len()
        ));
    }
    if token.mac.len() != 32 {
        return Err(format!("mac must be 32 bytes, got {}", token.mac.len()));
    }
    let mut mac =
        HmacSha256::new_from_slice(session_secret).map_err(|e| format!("init HMAC: {}", e))?;
    mac.update(
        &session_token_sign_bytes(token)
            .map_err(|e| format!("serializing session token for MAC check: {}", e))?,
    );
    mac.verify_slice(&token.mac)
        .map_err(|_| "session_token MAC invalid".to_string())?;
    if now < token.issued_at {
        return Err("session_token not yet valid".to_string());
    }
    if now > token.valid_until {
        return Err("session_token expired".to_string());
    }
    Ok(())
}

pub fn verify_session_token(token: &SessionToken, session_secret: &[u8], now: i64) -> bool {
    verify_session_token_e(token, session_secret, now).is_ok()
}

#[cfg(all(test, feature = "std"))]
mod ed25519_signer_output_tests {
    use super::{
        check_ed25519_signer_output, hybrid_keypair_from_seeds, issue_key_rotation_statement,
        sign_both, test_hooks,
    };
    use crate::types::{HybridSignature, KeyRotationStatement};
    use crate::v2::signer::{sign_v2_statement_with_signer, LocalSignerV2};
    use crate::v2::{V2Context, V2ObjectType, V2SignError};
    use curve25519_dalek::constants::ED25519_BASEPOINT_POINT;
    use curve25519_dalek::edwards::EdwardsPoint;
    use curve25519_dalek::scalar::Scalar;
    use ed25519_dalek::{Signer as _, SigningKey, Verifier as _};
    use sha2::{Digest, Sha512};

    /// The output of RFC 8032 signing if its nonce scalar were 0 mod L: R is
    /// the identity and S = k*a. The cofactorless equation holds.
    fn identity_nonce_sign(key: &SigningKey, msg: &[u8]) -> [u8; 64] {
        let h = Sha512::digest(key.to_bytes());
        let mut clamped: [u8; 32] = h[..32].try_into().unwrap();
        clamped[0] &= 248;
        clamped[31] &= 127;
        clamped[31] |= 64;
        let a = Scalar::from_bytes_mod_order(clamped);
        assert_eq!((ED25519_BASEPOINT_POINT * a).compress().to_bytes(), key.verifying_key().to_bytes());
        let r = EdwardsPoint::default().compress().to_bytes();
        let mut kh = Sha512::new();
        kh.update(r);
        kh.update(key.verifying_key().as_bytes());
        kh.update(msg);
        let k = Scalar::from_bytes_mod_order_wide(&kh.finalize().into());
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&r);
        out[32..].copy_from_slice((k * a).as_bytes());
        out
    }

    /// Restores RFC 8032 signing when the test ends, even on panic.
    struct IdentityNonceSigning;

    impl IdentityNonceSigning {
        fn install() -> Self {
            test_hooks::ED25519_SIGN.with(|hook| hook.set(Some(identity_nonce_sign)));
            IdentityNonceSigning
        }
    }

    impl Drop for IdentityNonceSigning {
        fn drop(&mut self) {
            test_hooks::ED25519_SIGN.with(|hook| hook.set(None));
        }
    }

    #[test]
    fn identity_nonce_output_passes_cofactorless_verify_and_fails_the_check() {
        let key = SigningKey::from_bytes(&[0xa1; 32]);
        let msg = b"identity nonce";
        let sig = identity_nonce_sign(&key, msg);
        let ed_sig = ed25519_dalek::Signature::from_bytes(&sig);
        assert!(key.verifying_key().verify(msg, &ed_sig).is_ok(), "construction must satisfy the cofactorless equation");
        assert!(check_ed25519_signer_output(&key, msg, &sig).is_err());
        assert!(check_ed25519_signer_output(&key, msg, &key.sign(msg).to_bytes()).is_ok());
    }

    #[test]
    fn v1_signing_fails_closed_on_identity_nonce() {
        let (_, private) = hybrid_keypair_from_seeds(&[0xa1; 32], &[0xb1; 32]);
        let _hook = IdentityNonceSigning::install();
        let result = std::panic::catch_unwind(|| sign_both(b"challenge bytes", &private));
        assert!(result.is_err(), "sign_both emitted a signature with an identity nonce point");
    }

    /// Identity-nonce output for the key with seed 0xa2 only.
    fn identity_nonce_for_second_key(key: &SigningKey, msg: &[u8]) -> [u8; 64] {
        if key.to_bytes() == [0xa2; 32] {
            identity_nonce_sign(key, msg)
        } else {
            key.sign(msg).to_bytes()
        }
    }

    #[test]
    fn v1_key_rotation_leaves_the_statement_unsigned_when_the_new_key_fails() {
        // The old-key signature must not be written while the new-key
        // signature is refused: the caller never holds a half-signed statement.
        let (old_pub, old_priv) = hybrid_keypair_from_seeds(&[0xa1; 32], &[0xb1; 32]);
        let (new_pub, new_priv) = hybrid_keypair_from_seeds(&[0xa2; 32], &[0xb2; 32]);
        let empty = HybridSignature { ed25519: vec![], ml_dsa_65: vec![] };
        let mut stmt = KeyRotationStatement {
            version: 1,
            old_id: "old".into(),
            old_pub_key: old_pub,
            new_id: "new".into(),
            new_pub_key: new_pub,
            rotated_at: 1_800_000_000,
            reason: "routine".into(),
            signature_old: empty.clone(),
            signature_new: empty.clone(),
        };
        test_hooks::ED25519_SIGN.with(|hook| hook.set(Some(identity_nonce_for_second_key)));
        let _restore = IdentityNonceSigning;
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            issue_key_rotation_statement(&mut stmt, &old_priv, &new_priv)
        }));
        assert!(result.is_err(), "rotation signing emitted a signature with an identity nonce point");
        assert_eq!(stmt.signature_old, empty);
        assert_eq!(stmt.signature_new, empty);
    }

    #[test]
    fn v2_local_signing_fails_closed_on_identity_nonce() {
        let (public, private) = hybrid_keypair_from_seeds(&[0xa1; 32], &[0xb1; 32]);
        let _hook = IdentityNonceSigning::install();
        let signer = LocalSignerV2::new(&private).unwrap();
        let result = sign_v2_statement_with_signer(
            &V2Context::background(),
            V2ObjectType::DelegationCertificate,
            b"{}",
            &signer,
            &public,
        );
        match result {
            Err(V2SignError::SignatureRejected(e)) => {
                assert_eq!(e.class, crate::v2::V2ErrorClass::InvalidSignature)
            }
            other => panic!("typed local signing returned {other:?}"),
        }
    }
}
