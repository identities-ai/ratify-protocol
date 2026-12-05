package v2vectors

import (
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	ratify "github.com/identities-ai/ratify-protocol/v2"
	"github.com/identities-ai/ratify-protocol/v2/internal/ed25519vectors"
)

// Ed25519 acceptance vectors (SPEC-v2 §2.2). Each case is one typed
// statement under code 0x0001 whose Ed25519 component is one edge class,
// beside an ML-DSA-65 component that is valid over the same M and context
// unless the case tests ML-DSA-65 itself. internal/ed25519vectors builds the
// same classes for v1 and computes every verdict from the specification's
// rules rather than from a verifier.

const ed25519AcceptanceFile = "ed25519-acceptance.json"

type ed25519AcceptanceCaseJSON struct {
	Name                string         `json:"name"`
	Class               string         `json:"class"`
	Description         string         `json:"description"`
	ObjectTypeCode      uint16         `json:"object_type_code"`
	SignableB64         string         `json:"signable_b64"`
	MessageB64          string         `json:"message_b64"`
	PublicKey           map[string]any `json:"public_key"`
	Signature           map[string]any `json:"signature"`
	Valid               bool           `json:"valid"`
	ExpectedErrorClass  *string        `json:"expected_error_class"`
	MLDSA65Valid        bool           `json:"ml_dsa_65_valid"`
	RFC8032Cofactorless bool           `json:"rfc8032_cofactorless"`
	ZIP215              bool           `json:"zip215"`
}

type ed25519AcceptanceFileJSON struct {
	Version     int                         `json:"version"`
	Description string                      `json:"description"`
	Semantics   map[string]string           `json:"semantics"`
	Cases       []ed25519AcceptanceCaseJSON `json:"cases"`
}

func ed25519AcceptanceSignable(name string) []byte {
	return []byte("ratify-protocol v2 ed25519 acceptance vector: " + name)
}

func (g *gen) ed25519AcceptanceFile() any {
	keys := ed25519vectors.Keys()
	cases := ed25519vectors.Build(func(name string) []byte {
		return message(codeDelegation, ed25519AcceptanceSignable(name))
	})
	f := ed25519AcceptanceFileJSON{
		Version: 1,
		Description: "Ed25519 acceptance (SPEC-v2 §2.2; the same algorithm as SPEC.md §8.2.1). Each case is a typed statement: " +
			"verify signature over signable_b64 under object_type_code with public_key using the SDK's typed statement verifier " +
			"(message_b64 is the §3.1 transcript M it signs). Verification succeeds exactly when valid is true; otherwise it fails " +
			"with expected_error_class. Every case except ml_dsa_65_invalid carries a valid ML-DSA-65 component (ml_dsa_65_valid), " +
			"so only the Ed25519 rule under test can reject it.",
		Semantics: map[string]string{
			"class":                "positive, noncanonical_a, noncanonical_r, off_curve_a, off_curve_r, noncanonical_s, identity_a, identity_r, small_order_a, small_order_r, mixed_order_a, mixed_order_r, or ml_dsa_65_invalid",
			"rfc8032_cofactorless": "informative: RFC 8032 canonical decoding (§5.1.3), S < L, and [S]B = R + [k]A, without the subgroup and identity checks; not a verification result",
			"zip215":               "informative: ZIP-215 decoding (y reduced modulo p, the parity bit of a zero x ignored), S < L, and [8][S]B = [8]R + [8][k]A; not a verification result",
		},
	}
	for _, c := range cases {
		key := keys[c.MLDSAKey]
		ml := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(key.Priv.MLDSA65, c.Message, mldsaContext(codeDelegation), false, ml); err != nil {
			panic(err)
		}
		if c.CorruptMLDSA {
			ml[len(ml)-1] ^= 0x01
		}
		var mlPub mldsa65.PublicKey
		if err := mlPub.UnmarshalBinary(key.Pub.MLDSA65); err != nil {
			panic(err)
		}
		mlValid := mldsa65.Verify(&mlPub, c.Message, mldsaContext(codeDelegation), ml)
		if mlValid == c.CorruptMLDSA {
			panic(fmt.Sprintf("%s: ML-DSA-65 component validity %v", c.Name, mlValid))
		}
		var class *string
		if !c.Valid {
			class = strp("invalid_signature")
		}
		f.Cases = append(f.Cases, ed25519AcceptanceCaseJSON{
			Name:                c.Name,
			Class:               c.Class,
			Description:         c.Description,
			ObjectTypeCode:      codeDelegation,
			SignableB64:         b64(ed25519AcceptanceSignable(c.Name)),
			MessageB64:          b64(c.Message),
			PublicKey:           pubJSON(ratify.HybridPublicKey{Ed25519: c.PublicKey, MLDSA65: key.Pub.MLDSA65}),
			Signature:           sigJSON(ratify.HybridSignature{Ed25519: c.Signature, MLDSA65: ml}),
			Valid:               c.Valid,
			ExpectedErrorClass:  class,
			MLDSA65Valid:        mlValid,
			RFC8032Cofactorless: c.RFC8032Cofactorless,
			ZIP215:              c.ZIP215,
		})
	}
	return f
}
