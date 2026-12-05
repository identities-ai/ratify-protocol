package stricted25519

import (
	"crypto/ed25519"
	"testing"
)

func TestVerifyHonestSignatureAndInvalidInputs(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	public := key.Public().(ed25519.PublicKey)
	message := []byte("strict acceptance")
	signature := ed25519.Sign(key, message)
	if !Verify(public, message, signature) {
		t.Fatal("valid RFC 8032 signature rejected")
	}
	if Verify(public, []byte("different message"), signature) {
		t.Fatal("signature accepted for different message")
	}
	if Verify(public[:31], message, signature) || Verify(public, message, signature[:63]) {
		t.Fatal("malformed lengths accepted")
	}
	if ValidPoint(make([]byte, ed25519.PublicKeySize)) {
		t.Fatal("invalid prime-order point accepted")
	}
}
