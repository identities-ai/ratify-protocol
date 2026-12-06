package ratify

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"strings"
	"testing"

	"filippo.io/edwards25519"
)

func TestSignBothRejectsInconsistentEd25519Key(t *testing.T) {
	_, private, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := GenerateHybridKeypair()
	if err != nil {
		t.Fatal(err)
	}

	// An inconsistent private key must never produce an unusable hybrid signature.
	copy(private.Ed25519[ed25519.SeedSize:], other.Ed25519)
	signature, err := signBoth([]byte("signer output validation"), private)
	if err == nil || len(signature.Ed25519) != 0 || len(signature.MLDSA65) != 0 {
		t.Fatal("signer did not fail closed")
	}
}

// identityNonceSign returns the Ed25519 component RFC 8032 signing would
// produce if its nonce scalar were 0 mod L: R is the identity and S = k*a.
// The cofactorless equation holds, so a library verifier accepts it, and
// the acceptance algorithm rejects it (SPEC §8.2.1).
func identityNonceSign(priv ed25519.PrivateKey, msg []byte) []byte {
	h := sha512.Sum512(priv[:ed25519.SeedSize])
	a, err := edwards25519.NewScalar().SetBytesWithClamping(h[:32])
	if err != nil {
		panic(err)
	}
	r := edwards25519.NewIdentityPoint().Bytes()
	kh := sha512.New()
	kh.Write(r)
	kh.Write(priv[ed25519.SeedSize:])
	kh.Write(msg)
	k, err := edwards25519.NewScalar().SetUniformBytes(kh.Sum(nil))
	if err != nil {
		panic(err)
	}
	return append(r, edwards25519.NewScalar().Multiply(k, a).Bytes()...)
}

// withRFC8032Sign replaces RFC 8032 signing for the duration of the test
// and returns how many times the replacement ran.
func withRFC8032Sign(t *testing.T, sign func(ed25519.PrivateKey, []byte) []byte) *int {
	t.Helper()
	saved := rfc8032Sign
	calls := new(int)
	rfc8032Sign = func(priv ed25519.PrivateKey, msg []byte) []byte {
		*calls++
		return sign(priv, msg)
	}
	t.Cleanup(func() { rfc8032Sign = saved })
	return calls
}

// refusedOutput reports whether err is the signer-output refusal.
func refusedOutput(err error) bool {
	return err != nil && strings.Contains(err.Error(), "Ed25519 signing output invalid")
}

func signerOutputTestKey(t *testing.T, ed, ml byte) (HybridPublicKey, HybridPrivateKey) {
	t.Helper()
	pub, priv, err := HybridKeypairFromSeeds([32]byte(bytes.Repeat([]byte{ed}, 32)), [32]byte(bytes.Repeat([]byte{ml}, 32)))
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// TestEd25519IdentityNonceOutputPassesLibraryVerify pins why the signer
// check exists: crypto/ed25519 accepts the identity-nonce output and the
// acceptance algorithm does not.
func TestEd25519IdentityNonceOutputPassesLibraryVerify(t *testing.T) {
	pub, priv := signerOutputTestKey(t, 0xa1, 0xb1)
	msg := []byte("identity nonce")
	sig := identityNonceSign(priv.Ed25519, msg)
	if !ed25519.Verify(pub.Ed25519, msg, sig) {
		t.Fatal("crypto/ed25519 rejects the identity-nonce output; the construction is wrong")
	}
	if err := verifyBoth(msg, HybridSignature{Ed25519: sig, MLDSA65: mustSignBoth(t, msg, priv).MLDSA65}, pub); err == nil {
		t.Fatal("verifyBoth accepts an identity nonce point")
	}
}

func mustSignBoth(t *testing.T, msg []byte, priv HybridPrivateKey) HybridSignature {
	t.Helper()
	sig, err := signBoth(msg, priv)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// TestV1SignersFailClosedOnIdentityNonce: every v1 signing path goes through
// signBoth, which must emit nothing when RFC 8032 signing yields an identity
// nonce point (SPEC §8.1).
func TestV1SignersFailClosedOnIdentityNonce(t *testing.T) {
	_, priv := signerOutputTestKey(t, 0xa1, 0xb1)
	agentPub, _ := signerOutputTestKey(t, 0xa2, 0xb2)
	calls := withRFC8032Sign(t, identityNonceSign)
	if sig, err := SignChallenge(make([]byte, 32), 1800000000, priv); !refusedOutput(err) || sig.Ed25519 != nil || sig.MLDSA65 != nil {
		t.Fatalf("SignChallenge = %v, %v; want an error and no signature", sig, err)
	}
	cert := DelegationCert{
		CertID: "identity-nonce", Version: ProtocolVersion,
		IssuerID: DeriveID(priv.Public()), IssuerPubKey: priv.Public(),
		SubjectID: DeriveID(agentPub), SubjectPubKey: agentPub,
		Scope: []string{ScopeMeetingAttend}, IssuedAt: 1800000000, ExpiresAt: 1800003600,
	}
	if err := IssueDelegation(&cert, priv); !refusedOutput(err) || cert.Signature.Ed25519 != nil || cert.Signature.MLDSA65 != nil {
		t.Fatalf("IssueDelegation = %v with signature %v; want an error and no signature", err, cert.Signature)
	}
	if *calls != 2 {
		t.Fatalf("RFC 8032 signing ran %d times, want 2", *calls)
	}
}

// TestV1KeyRotationLeavesStatementUnsignedWhenNewKeyFails: the old-key
// signature is not written while the new-key signature is refused, so the
// caller never holds a half-signed statement.
func TestV1KeyRotationLeavesStatementUnsignedWhenNewKeyFails(t *testing.T) {
	oldPub, oldPriv := signerOutputTestKey(t, 0xa1, 0xb1)
	newPub, newPriv := signerOutputTestKey(t, 0xa2, 0xb2)
	calls := withRFC8032Sign(t, func(priv ed25519.PrivateKey, msg []byte) []byte {
		if bytes.Equal(priv, newPriv.Ed25519) {
			return identityNonceSign(priv, msg)
		}
		return ed25519.Sign(priv, msg)
	})
	stmt := KeyRotationStatement{
		Version: ProtocolVersion,
		OldID:   DeriveID(oldPub), OldPubKey: oldPub,
		NewID: DeriveID(newPub), NewPubKey: newPub,
		RotatedAt: 1800000000, Reason: "routine",
	}
	if err := IssueKeyRotationStatement(&stmt, oldPriv, newPriv); !refusedOutput(err) || *calls != 2 {
		t.Fatalf("IssueKeyRotationStatement = %v after %d signing calls; want the refusal after signing with both keys", err, *calls)
	}
	if stmt.SignatureOld.Ed25519 != nil || stmt.SignatureOld.MLDSA65 != nil || stmt.SignatureNew.Ed25519 != nil || stmt.SignatureNew.MLDSA65 != nil {
		t.Fatalf("statement holds a signature after a refused rotation: %+v %+v", stmt.SignatureOld, stmt.SignatureNew)
	}
}
