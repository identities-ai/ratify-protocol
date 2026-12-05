package ratify

import (
	"crypto/ed25519"
	"testing"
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
