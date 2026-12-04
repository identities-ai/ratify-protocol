package main

import (
	"crypto/sha256"
	"fmt"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	ratify "github.com/identities-ai/ratify-protocol/v2"
	"github.com/identities-ai/ratify-protocol/v2/internal/ed25519vectors"
)

// The Ed25519 acceptance corpus for v1 (SPEC §8.2.1, §14). Each case is a
// hybrid challenge signature (SPEC §6.4.2) whose Ed25519 component is one
// edge class, beside an ML-DSA-65 component that is valid over the same
// bytes unless the case tests ML-DSA-65 itself. The verdicts come from
// internal/ed25519vectors, which computes them from the specification's
// rules rather than from a verifier.

type ed25519AcceptanceBlock struct {
	Cases []ed25519AcceptanceCase `json:"cases"`
}

type ed25519AcceptanceCase struct {
	Name                string                 `json:"name"`
	Class               string                 `json:"class"`
	Description         string                 `json:"description"`
	PublicKey           ratify.HybridPublicKey `json:"public_key"`
	Challenge           []byte                 `json:"challenge"`
	ChallengeAt         int64                  `json:"challenge_at"`
	Message             []byte                 `json:"message"`
	Signature           ratify.HybridSignature `json:"signature"`
	Valid               bool                   `json:"valid"`
	MLDSA65Valid        bool                   `json:"ml_dsa_65_valid"`
	RFC8032Cofactorless bool                   `json:"rfc8032_cofactorless"`
	ZIP215              bool                   `json:"zip215"`
}

func ed25519AcceptanceChallenge(name string) []byte {
	h := sha256.Sum256([]byte("ratify-testvector-v1:ed25519-acceptance:" + name))
	return h[:]
}

func genEd25519Acceptance() *fixture {
	keys := ed25519vectors.Keys()
	cases := ed25519vectors.Build(func(name string) []byte {
		return ratify.ChallengeSignBytes(ed25519AcceptanceChallenge(name), fixtureNow)
	})
	block := &ed25519AcceptanceBlock{}
	for _, c := range cases {
		key := keys[c.MLDSAKey]
		ml := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(key.Priv.MLDSA65, c.Message, nil, false, ml); err != nil {
			panic(err)
		}
		if c.CorruptMLDSA {
			ml[len(ml)-1] ^= 0x01
		}
		var mlPub mldsa65.PublicKey
		if err := mlPub.UnmarshalBinary(key.Pub.MLDSA65); err != nil {
			panic(err)
		}
		mlValid := mldsa65.Verify(&mlPub, c.Message, nil, ml)
		if mlValid == c.CorruptMLDSA {
			panic(fmt.Sprintf("%s: ML-DSA-65 component validity %v", c.Name, mlValid))
		}
		block.Cases = append(block.Cases, ed25519AcceptanceCase{
			Name:                c.Name,
			Class:               c.Class,
			Description:         c.Description,
			PublicKey:           ratify.HybridPublicKey{Ed25519: c.PublicKey, MLDSA65: key.Pub.MLDSA65},
			Challenge:           ed25519AcceptanceChallenge(c.Name),
			ChallengeAt:         fixtureNow,
			Message:             c.Message,
			Signature:           ratify.HybridSignature{Ed25519: c.Signature, MLDSA65: ml},
			Valid:               c.Valid,
			MLDSA65Valid:        mlValid,
			RFC8032Cofactorless: c.RFC8032Cofactorless,
			ZIP215:              c.ZIP215,
		})
	}
	return &fixture{
		Name: "ed25519_acceptance",
		Description: "Ed25519 acceptance algorithm (SPEC §8.2.1). Each case is a hybrid challenge signature over " +
			"message = challenge || big-endian uint64(challenge_at) (SPEC §6.4.2). Challenge signature verification " +
			"MUST succeed exactly when valid is true. Every case except ml_dsa_65_invalid carries a valid ML-DSA-65 " +
			"component (ml_dsa_65_valid), so only the Ed25519 rule under test can reject it. rfc8032_cofactorless " +
			"(RFC 8032 canonical decoding, S < L, [S]B = R + [k]A) and zip215 (ZIP-215 decoding and the cofactored " +
			"equation) are informative and are not verification results.",
		ProtocolVersion:   ratify.ProtocolVersion,
		Kind:              "ed25519_acceptance",
		Ed25519Acceptance: block,
	}
}

// genRejectEd25519IdentityRCert: the root signs its delegation with the
// Ed25519 component an RFC 8032 signer produces when its nonce scalar is 0
// mod L (R is the identity). The cofactorless equation holds and ML-DSA-65
// is valid; SPEC §8.2.1 rejects the identity nonce point, so full bundle
// verification fails with bad_signature.
func genRejectEd25519IdentityRCert() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000072",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	signable, err := ratify.DelegationSignBytes(&cert)
	if err != nil {
		panic(err)
	}
	var seed [32]byte
	copy(seed[:], human.priv.Ed25519[:32])
	cert.Signature.Ed25519 = ed25519vectors.IdentityNonceSignature(seed, signable)
	challenge := deterministicChallenge("reject_ed25519_identity_r_cert")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)
	fx := buildVerifyFixture(
		"reject_ed25519_identity_r_cert",
		"SECURITY (Ed25519 acceptance, SPEC §8.2.1): the delegation cert's Ed25519 component has the identity "+
			"as its nonce point R and S = k*a, so it satisfies the cofactorless equation, and its ML-DSA-65 "+
			"component is valid. The identity nonce point is rejected. Rejected with bad_signature.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeMeetingAttend, Now: unixTime(fixtureNow)},
	)
	requireEd25519Rejection(fx, "bad_signature")
	return fx
}

// genRejectEd25519IdentityAgentKey: the agent key's Ed25519 component is the
// identity point. With R the identity and S = 0 the cofactorless equation
// holds for every challenge, and the ML-DSA-65 challenge component is
// valid. SPEC §8.2.1 rejects the identity key, so full bundle verification
// fails with bad_challenge_sig.
func genRejectEd25519IdentityAgentKey() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	agent.PublicKey.Ed25519 = ed25519vectors.IdentityEncoding()
	agent.ID = ratify.DeriveID(agent.PublicKey)
	agent.Ed25519SeedHex = ""
	cert := buildCert(
		"00000000-0000-0000-0000-000000000073",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("reject_ed25519_identity_agent_key")
	signable := ratify.ChallengeSignBytes(challenge, fixtureNow)
	ml := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(agent.priv.MLDSA65, signable, nil, false, ml); err != nil {
		panic(err)
	}
	bundle := ratify.ProofBundle{
		AgentID:     agent.ID,
		AgentPubKey: agent.PublicKey,
		Delegations: []ratify.DelegationCert{cert},
		Challenge:   challenge,
		ChallengeAt: fixtureNow,
		ChallengeSig: ratify.HybridSignature{
			Ed25519: append(ed25519vectors.IdentityEncoding(), make([]byte, 32)...),
			MLDSA65: ml,
		},
	}
	fx := buildVerifyFixture(
		"reject_ed25519_identity_agent_key",
		"SECURITY (Ed25519 acceptance, SPEC §8.2.1): the agent key's Ed25519 component is the identity point "+
			"(ed25519_seed_hex is empty: no seed yields it). Its challenge signature has R = identity and S = 0, "+
			"which satisfies the cofactorless equation for every challenge, beside a valid ML-DSA-65 component. "+
			"The identity key is rejected. Rejected with bad_challenge_sig.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeMeetingAttend, Now: unixTime(fixtureNow)},
	)
	requireEd25519Rejection(fx, "bad_challenge_sig")
	return fx
}

// requireEd25519Rejection checks the verifier's result against the outcome
// the specification requires, so a verifier regression cannot be written
// into the fixture as its expected result.
func requireEd25519Rejection(fx *fixture, status string) {
	r := fx.Expected.VerifyResult
	if r == nil || r.Valid || !strings.HasPrefix(r.ErrorReason, status+": ") || !strings.HasSuffix(r.ErrorReason, "Ed25519 signature invalid") {
		panic(fmt.Sprintf("%s: verifier result %+v, want %s with an Ed25519 rejection", fx.Name, r, status))
	}
}
