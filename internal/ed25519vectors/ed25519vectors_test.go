package ed25519vectors

import (
	"crypto/ed25519"
	"testing"
)

// TestBuildClaimsHold builds the cases for two unrelated message functions.
// Build panics when a construction does not produce the verdicts its case
// claims, so this also guards every grinding loop.
func TestBuildClaimsHold(t *testing.T) {
	for _, prefix := range []string{"profile-a/", "profile-b/"} {
		cases := Build(func(name string) []byte { return []byte(prefix + name) })
		classes := map[string]bool{}
		names := map[string]bool{}
		for _, c := range cases {
			if names[c.Name] {
				t.Fatalf("duplicate case %s", c.Name)
			}
			names[c.Name] = true
			classes[c.Class] = true
			// The library's cofactorless verifier and the strict rules agree on
			// every case with canonical, prime-order points.
			if c.Class == "positive" && !ed25519.Verify(c.PublicKey, c.Message, c.Signature) {
				t.Fatalf("%s: positive does not verify", c.Name)
			}
		}
		for _, class := range []string{
			"positive", "noncanonical_a", "noncanonical_r", "off_curve_a", "off_curve_r", "noncanonical_s",
			"identity_a", "identity_r", "small_order_a", "small_order_r", "mixed_order_a", "mixed_order_r",
			"ml_dsa_65_invalid",
		} {
			if !classes[class] {
				t.Errorf("%s: no case of class %s", prefix, class)
			}
		}
	}
}

// TestVerdictsRejectSignerIdentityNonce pins the signer-output case: an
// identity nonce point satisfies RFC 8032's equation and is still rejected.
func TestVerdictsRejectSignerIdentityNonce(t *testing.T) {
	for _, c := range Build(func(name string) []byte { return []byte(name) }) {
		if c.Name == "identity_r" {
			if c.Valid || !c.RFC8032Cofactorless || !c.ZIP215 {
				t.Fatalf("identity_r verdicts %v %v %v", c.Valid, c.RFC8032Cofactorless, c.ZIP215)
			}
			return
		}
	}
	t.Fatal("no identity_r case")
}
