package ratify

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"filippo.io/edwards25519"
)

// identityNonceSign returns the Ed25519 component RFC 8032 signing would
// produce if its nonce scalar were 0 mod L: R is the identity and S = k*a.
// The cofactorless equation holds, so a library verifier accepts it, and
// the acceptance algorithm rejects it (SPEC §8.2.1, SPEC-v2 §2.2).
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

// withIdentityNonceSigning makes every RFC 8032 signing call in the package
// return the identity-nonce output for the duration of the test.
func withIdentityNonceSigning(t *testing.T) {
	t.Helper()
	saved := rfc8032Sign
	rfc8032Sign = identityNonceSign
	t.Cleanup(func() { rfc8032Sign = saved })
}

func ed25519AcceptanceTestKey(t *testing.T) (HybridPublicKey, HybridPrivateKey) {
	t.Helper()
	var edSeed, mlSeed [32]byte
	for i := range edSeed {
		edSeed[i], mlSeed[i] = 0xa1, 0xb1
	}
	pub, priv, err := HybridKeypairFromSeeds(edSeed, mlSeed)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// TestEd25519IdentityNonceOutputPassesLibraryVerify pins why the signer
// check exists: crypto/ed25519 accepts the identity-nonce output and the
// acceptance algorithm does not.
func TestEd25519IdentityNonceOutputPassesLibraryVerify(t *testing.T) {
	pub, priv := ed25519AcceptanceTestKey(t)
	msg := []byte("identity nonce")
	sig := identityNonceSign(priv.Ed25519, msg)
	if !ed25519.Verify(pub.Ed25519, msg, sig) {
		t.Fatal("crypto/ed25519 rejects the identity-nonce output; the construction is wrong")
	}
	if ed25519VerifyStrict(pub.Ed25519, msg, sig) {
		t.Fatal("the acceptance algorithm accepts an identity nonce point")
	}
	if err := checkEd25519SignerOutput(priv.Ed25519, msg, sig); err == nil {
		t.Fatal("signer-output check accepts an identity nonce point")
	}
	if err := checkEd25519SignerOutput(priv.Ed25519, msg, ed25519.Sign(priv.Ed25519, msg)); err != nil {
		t.Fatalf("signer-output check rejects an honest signature: %v", err)
	}
}

// TestV1SignersFailClosedOnIdentityNonce: every v1 signing path goes through
// signBoth, which must emit nothing when RFC 8032 signing yields an identity
// nonce point (SPEC §8.1).
func TestV1SignersFailClosedOnIdentityNonce(t *testing.T) {
	_, priv := ed25519AcceptanceTestKey(t)
	agentPub, _ := ed25519AcceptanceTestKey(t)
	withIdentityNonceSigning(t)

	if sig, err := SignChallenge(make([]byte, 32), 1800000000, priv); err == nil || sig.Ed25519 != nil || sig.MLDSA65 != nil {
		t.Fatalf("SignChallenge = %v, %v; want an error and no signature", sig, err)
	}
	cert := DelegationCert{
		CertID: "identity-nonce", Version: ProtocolVersion,
		IssuerID: DeriveID(priv.Public()), IssuerPubKey: priv.Public(),
		SubjectID: DeriveID(agentPub), SubjectPubKey: agentPub,
		Scope: []string{ScopeMeetingAttend}, IssuedAt: 1800000000, ExpiresAt: 1800003600,
	}
	if err := IssueDelegation(&cert, priv); err == nil || cert.Signature.Ed25519 != nil || cert.Signature.MLDSA65 != nil {
		t.Fatalf("IssueDelegation = %v with signature %v; want an error and no signature", err, cert.Signature)
	}
}

// TestV2SignersFailClosedOnIdentityNonce: the typed v2 path with an
// in-process key fails with invalid_signature and returns no signature
// (SPEC-v2 §2.2, §3.2 item 3).
func TestV2SignersFailClosedOnIdentityNonce(t *testing.T) {
	pub, priv := ed25519AcceptanceTestKey(t)
	withIdentityNonceSigning(t)

	sig, err := signV2StatementWithSigner(context.Background(), v2DelegationCertificate, []byte("signable"), localSignerV2{priv: priv}, pub)
	if err == nil || V2ErrorClassOf(err) != V2ErrInvalidSignature || sig.Ed25519 != nil || sig.MLDSA65 != nil {
		t.Fatalf("typed local signing = %v, %v; want invalid_signature and no signature", sig, err)
	}
	if sig, err := signV2Statement(v2DelegationCertificate, []byte("signable"), priv); err == nil || sig.Ed25519 != nil {
		t.Fatalf("signV2Statement = %v, %v; want an error and no signature", sig, err)
	}
}

// TestV2Ed25519AcceptanceVectors runs testvectors/v2/ed25519-acceptance.json
// through the typed statement verifier every v2 object uses.
func TestV2Ed25519AcceptanceVectors(t *testing.T) {
	var f struct {
		Cases []struct {
			Name               string          `json:"name"`
			ObjectTypeCode     uint16          `json:"object_type_code"`
			SignableB64        string          `json:"signable_b64"`
			MessageB64         string          `json:"message_b64"`
			PublicKey          HybridPublicKey `json:"public_key"`
			Signature          HybridSignature `json:"signature"`
			Valid              bool            `json:"valid"`
			ExpectedErrorClass *string         `json:"expected_error_class"`
		} `json:"cases"`
	}
	data, err := os.ReadFile("testvectors/v2/ed25519-acceptance.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) == 0 {
		t.Fatal("no cases")
	}
	for _, c := range f.Cases {
		t.Run(c.Name, func(t *testing.T) {
			signable, err := base64.StdEncoding.DecodeString(c.SignableB64)
			if err != nil {
				t.Fatal(err)
			}
			message, err := v2SigningMessage(v2ObjectType(c.ObjectTypeCode), signable)
			if err != nil {
				t.Fatal(err)
			}
			if want, _ := base64.StdEncoding.DecodeString(c.MessageB64); !bytes.Equal(message, want) {
				t.Fatal("transcript M differs from message_b64")
			}
			err = verifyV2Statement(v2ObjectType(c.ObjectTypeCode), signable, c.Signature, c.PublicKey)
			if c.Valid {
				if err != nil {
					t.Fatalf("rejected a valid case: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("accepted an invalid case")
			}
			if c.ExpectedErrorClass == nil || string(V2ErrorClassOf(err)) != *c.ExpectedErrorClass {
				t.Fatalf("class %q, want %v: %v", V2ErrorClassOf(err), c.ExpectedErrorClass, err)
			}
		})
	}
}
