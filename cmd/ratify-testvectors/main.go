// Command ratify-testvectors regenerates the canonical Ratify Protocol v1
// test vectors from fixed seeds. The output is a set of self-contained JSON
// files that other-language implementations (JS, Python, Rust, etc.) can use
// to verify correctness of their canonical serialization, signing, and
// verification logic.
//
// Every fixture is deterministic: private keys derive from hardcoded 32-byte
// seeds, timestamps are fixed, and challenge bytes are derived from the
// fixture name. Re-running this generator MUST produce byte-identical output
// to the committed fixture files.
//
// Usage:
//
//	go run ./cmd/ratify-testvectors                     # default output dir
//	go run ./cmd/ratify-testvectors -out /tmp/vectors    # custom output
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	ratify "github.com/identities-ai/ratify-protocol/v2"
	"github.com/identities-ai/ratify-protocol/v2/internal/timewindowcases"
)

// signCertBypassingIssuanceHygiene signs a cert directly with both key
// components, skipping IssueDelegation's issuance hygiene. It exists ONLY
// so this generator can produce the externally-created certificate shapes
// that decoders MUST accept and verification MUST fail closed (e.g. the
// jointly unsatisfiable resource-constraint pair). It is deliberately not
// part of the SDK's public API: an exported unchecked issuer would be a
// production footgun that undermines the issuance boundary.
func signCertBypassingIssuanceHygiene(cert *ratify.DelegationCert, priv ratify.HybridPrivateKey) {
	if cert.Constraints == nil {
		cert.Constraints = []ratify.Constraint{}
	}
	data, err := ratify.DelegationSignBytes(cert)
	if err != nil {
		panic(fmt.Errorf("sign bytes for %s: %w", cert.CertID, err))
	}
	signCertOverBytes(cert, data, priv)
}

// signCertOverBytes signs the given bytes as the cert's signable. It lets a
// fixture carry a signature over bytes the reference encoder refuses to
// produce, so verifiers can be checked to refuse them too.
func signCertOverBytes(cert *ratify.DelegationCert, data []byte, priv ratify.HybridPrivateKey) {
	edSig := ed25519.Sign(priv.Ed25519, data)
	mlSig := make([]byte, mldsa65.SignatureSize)
	// Deterministic mode, no domain separator — identical to the SDK's
	// signing path, so fixture bytes are reproducible.
	if err := mldsa65.SignTo(priv.MLDSA65, data, nil, false, mlSig); err != nil {
		panic(fmt.Errorf("ML-DSA-65 sign for %s: %w", cert.CertID, err))
	}
	cert.Signature = ratify.HybridSignature{Ed25519: edSig, MLDSA65: mlSig}
}

// Canonical fixed timestamps. 1800000000 is 2027-01-15 08:00:00 UTC — far
// enough in the future that "now" offsets make sense both forward and back.
const (
	fixtureNow       = int64(1800000000)
	fixtureIssuedAt  = int64(1799996400) // now - 1h
	fixtureExpiresAt = int64(1800082800) // now + 23h
)

// ============================================================================
// Entity, cert, bundle, and fixture builders
// ============================================================================

// entity is a keyed participant in a fixture (human root, intermediate, or agent).
// v1 uses hybrid keypairs: one Ed25519 + one ML-DSA-65, each derived from its
// own 32-byte seed. Seeds are chosen per-role for readability:
//
//	human_root   → Ed25519 seed 0x01*32, ML-DSA-65 seed 0xFE*32
//	agent        → Ed25519 seed 0x02*32, ML-DSA-65 seed 0xFD*32
//	intermediate → Ed25519 seed 0x03*32, ML-DSA-65 seed 0xFC*32
//	...etc
//
// (The ML-DSA-65 seed is the bitwise complement of the Ed25519 seed byte, so
// the two are visually distinct in fixture files.)
type entity struct {
	Role           string                 `json:"role"`
	Ed25519SeedHex string                 `json:"ed25519_seed_hex"`
	MLDSA65SeedHex string                 `json:"ml_dsa_65_seed_hex"`
	PublicKey      ratify.HybridPublicKey `json:"public_key"`
	ID             string                 `json:"id"`

	priv ratify.HybridPrivateKey
}

// newEntity derives a deterministic hybrid keypair from a single byte pattern.
// The Ed25519 seed is 32 bytes of `b`; the ML-DSA-65 seed is 32 bytes of ^b.
func newEntity(role string, b byte) entity {
	var edSeed, mlSeed [32]byte
	for i := range edSeed {
		edSeed[i] = b
		mlSeed[i] = ^b
	}
	pub, priv, err := ratify.HybridKeypairFromSeeds(edSeed, mlSeed)
	if err != nil {
		panic(fmt.Errorf("newEntity(%s): %w", role, err))
	}
	return entity{
		Role:           role,
		Ed25519SeedHex: hex.EncodeToString(edSeed[:]),
		MLDSA65SeedHex: hex.EncodeToString(mlSeed[:]),
		PublicKey:      pub,
		ID:             ratify.DeriveID(pub),
		priv:           priv,
	}
}

// buildCert constructs and signs a DelegationCert with the issuer's hybrid
// private key.
func buildCert(certID string, issuer, subject entity, scope []string, issuedAt, expiresAt int64) ratify.DelegationCert {
	return buildCertWithConstraints(certID, issuer, subject, scope, nil, issuedAt, expiresAt)
}

// buildCertWithConstraints is the constraint-aware variant. Used by the
// constraint conformance fixtures.
func buildCertWithConstraints(certID string, issuer, subject entity, scope []string, constraints []ratify.Constraint, issuedAt, expiresAt int64) ratify.DelegationCert {
	cert := ratify.DelegationCert{
		CertID:        certID,
		Version:       ratify.ProtocolVersion,
		IssuerID:      issuer.ID,
		IssuerPubKey:  issuer.PublicKey,
		SubjectID:     subject.ID,
		SubjectPubKey: subject.PublicKey,
		Scope:         scope,
		Constraints:   constraints,
		IssuedAt:      issuedAt,
		ExpiresAt:     expiresAt,
	}
	if err := ratify.IssueDelegation(&cert, issuer.priv); err != nil {
		panic(fmt.Errorf("sign cert %s: %w", certID, err))
	}
	return cert
}

// buildBundle constructs a signed ProofBundle.
func buildBundle(agent entity, chain []ratify.DelegationCert, challenge []byte, challengeAt int64) ratify.ProofBundle {
	sig, err := ratify.SignChallenge(challenge, challengeAt, agent.priv)
	if err != nil {
		panic(fmt.Errorf("sign challenge for %s: %w", agent.Role, err))
	}
	return ratify.ProofBundle{
		AgentID:      agent.ID,
		AgentPubKey:  agent.PublicKey,
		Delegations:  chain,
		Challenge:    challenge,
		ChallengeAt:  challengeAt,
		ChallengeSig: sig,
	}
}

// buildSessionBoundBundle constructs a v1.1 session-bound ProofBundle. The
// 32-byte session_context is part of the challenge signing bytes and travels
// on the bundle so verifiers can compare it to their reconstructed context.
func buildSessionBoundBundle(agent entity, chain []ratify.DelegationCert, challenge []byte, challengeAt int64, sessionContext []byte) ratify.ProofBundle {
	sig, err := ratify.SignChallengeWithSessionContext(challenge, challengeAt, sessionContext, agent.priv)
	if err != nil {
		panic(fmt.Errorf("sign session-bound challenge for %s: %w", agent.Role, err))
	}
	return ratify.ProofBundle{
		AgentID:        agent.ID,
		AgentPubKey:    agent.PublicKey,
		Delegations:    chain,
		Challenge:      challenge,
		ChallengeAt:    challengeAt,
		ChallengeSig:   sig,
		SessionContext: sessionContext,
	}
}

// buildStreamBoundBundle constructs a v1.1 stream-bound ProofBundle. The
// 32-byte stream_id and 8-byte big-endian stream_seq are appended to the
// challenge signing bytes, so a proxy cannot replay, reorder, or omit bundles
// within the stream without invalidating the signature.
func buildStreamBoundBundle(agent entity, chain []ratify.DelegationCert, challenge []byte, challengeAt int64, streamID []byte, streamSeq int64) ratify.ProofBundle {
	sig, err := ratify.SignChallengeWithStream(challenge, challengeAt, nil, streamID, streamSeq, agent.priv)
	if err != nil {
		panic(fmt.Errorf("sign stream-bound challenge for %s: %w", agent.Role, err))
	}
	return ratify.ProofBundle{
		AgentID:      agent.ID,
		AgentPubKey:  agent.PublicKey,
		Delegations:  chain,
		Challenge:    challenge,
		ChallengeAt:  challengeAt,
		ChallengeSig: sig,
		StreamID:     streamID,
		StreamSeq:    streamSeq,
	}
}

// deterministicChallenge derives a 32-byte challenge from a fixture-specific
// tag so each fixture has a stable, distinct challenge.
func deterministicChallenge(tag string) []byte {
	h := sha256.Sum256([]byte("ratify-testvector-v1:challenge:" + tag))
	return h[:]
}

// deterministicSessionContext derives a stable 32-byte session_context for
// v1.1 session-binding fixtures.
func deterministicSessionContext(tag string) []byte {
	h := sha256.Sum256([]byte("ratify-testvector-v1:session-context:" + tag))
	return h[:]
}

// deterministicStreamID derives a stable 32-byte stream_id for v1.1
// stream-binding fixtures.
func deterministicStreamID(tag string) []byte {
	h := sha256.Sum256([]byte("ratify-testvector-v1:stream-id:" + tag))
	return h[:]
}

// deterministicSessionSecret derives a stable 32-byte verifier session secret
// for v1.1 session_token fixtures. Real deployments use random secrets — the
// fixtures expose this value only because cross-SDK reproducibility requires
// it.
func deterministicSessionSecret(tag string) []byte {
	h := sha256.Sum256([]byte("ratify-testvector-v1:session-secret:" + tag))
	return h[:]
}

// ============================================================================
// Fixture schema
// ============================================================================

type fixture struct {
	Name            string                       `json:"name"`
	Description     string                       `json:"description"`
	ProtocolVersion int                          `json:"protocol_version"`
	Kind            string                       `json:"kind"` // "verify" | "scope" | "revocation" | "key_rotation" | "session_token" | "transaction_receipt"
	Entities        []entity                     `json:"entities,omitempty"`
	Timestamps      map[string]int64             `json:"timestamps,omitempty"`
	ChallengeHex    string                       `json:"challenge_hex,omitempty"`
	CertChain       []ratify.DelegationCert      `json:"cert_chain,omitempty"`
	Bundle          *ratify.ProofBundle          `json:"bundle,omitempty"`
	Revocation      *ratify.RevocationList       `json:"revocation_list,omitempty"`
	KeyRotation     *ratify.KeyRotationStatement `json:"key_rotation,omitempty"`
	SessionToken    *sessionTokenFixture         `json:"session_token,omitempty"`
	Receipt         *ratify.TransactionReceipt   `json:"transaction_receipt,omitempty"`
	RevocationPush  *ratify.RevocationPush       `json:"revocation_push,omitempty"`
	WitnessEntry    *ratify.WitnessEntry         `json:"witness_entry,omitempty"`
	ScopeInput      []string                     `json:"scope_input,omitempty"`
	// VerifierContext is an optional application-context snapshot the
	// conformance harness must feed into its local VerifierContext before
	// running Verify. Present only on fixtures that exercise first-class
	// Constraints. Callback-typed fields (e.g. invocations_in_window) are
	// expressed as a stubbed numeric value here and wired up in harness.
	VerifierContext *verifierContextInput `json:"verifier_context,omitempty"`
	// Ed25519Acceptance carries the cases of the ed25519_acceptance kind.
	Ed25519Acceptance *ed25519AcceptanceBlock `json:"ed25519_acceptance,omitempty"`
	Expected          expectedBlock           `json:"expected"`

	// wireRewrites edit the written JSON text, for a fixture whose wire
	// spelling differs from what encoding/json writes (not serialized).
	wireRewrites []wireRewrite
}

type wireRewrite struct {
	from, to string
	count    int
}

type expectedBlock struct {
	// verify kind
	DelegationSignBytesHex []string             `json:"delegation_sign_bytes_hex,omitempty"`
	ChallengeSignBytesHex  string               `json:"challenge_sign_bytes_hex,omitempty"`
	VerifyOptions          *verifyOptionsInput  `json:"verify_options,omitempty"`
	VerifyResult           *ratify.VerifyResult `json:"verify_result,omitempty"`

	// scope kind
	ExpandedScopes []string `json:"expanded_scopes,omitempty"`

	// revocation kind
	RevocationSignBytesHex        string `json:"revocation_sign_bytes_hex,omitempty"`
	RevocationSignatureEd25519Hex string `json:"revocation_signature_ed25519_hex,omitempty"`
	RevocationSignatureMLDSA65Hex string `json:"revocation_signature_ml_dsa_65_hex,omitempty"`

	// key_rotation kind
	KeyRotationSignBytesHex           string `json:"key_rotation_sign_bytes_hex,omitempty"`
	KeyRotationSignatureOldEd25519Hex string `json:"key_rotation_signature_old_ed25519_hex,omitempty"`
	KeyRotationSignatureOldMLDSA65Hex string `json:"key_rotation_signature_old_ml_dsa_65_hex,omitempty"`
	KeyRotationSignatureNewEd25519Hex string `json:"key_rotation_signature_new_ed25519_hex,omitempty"`
	KeyRotationSignatureNewMLDSA65Hex string `json:"key_rotation_signature_new_ml_dsa_65_hex,omitempty"`
	KeyRotationVerifyOK               *bool  `json:"key_rotation_verify_ok,omitempty"`
	KeyRotationErrorReason            string `json:"key_rotation_error_reason,omitempty"`

	// session_token kind
	SessionTokenSignBytesHex string                `json:"session_token_sign_bytes_hex,omitempty"`
	SessionTokenMACHex       string                `json:"session_token_mac_hex,omitempty"`
	StreamedTurn             *streamedTurnExpected `json:"streamed_turn,omitempty"`

	// transaction_receipt kind
	ReceiptSignBytesHex string `json:"receipt_sign_bytes_hex,omitempty"`
	ReceiptValid        *bool  `json:"receipt_valid,omitempty"`
	ReceiptErrorReason  string `json:"receipt_error_reason,omitempty"`

	// revocation_push kind
	RevocationPushSignBytesHex        string `json:"revocation_push_sign_bytes_hex,omitempty"`
	RevocationPushSignatureEd25519Hex string `json:"revocation_push_signature_ed25519_hex,omitempty"`
	RevocationPushSignatureMLDSA65Hex string `json:"revocation_push_signature_ml_dsa_65_hex,omitempty"`

	// witness_entry kind
	WitnessEntrySignBytesHex        string `json:"witness_entry_sign_bytes_hex,omitempty"`
	WitnessEntrySignatureEd25519Hex string `json:"witness_entry_signature_ed25519_hex,omitempty"`
	WitnessEntrySignatureMLDSA65Hex string `json:"witness_entry_signature_ml_dsa_65_hex,omitempty"`
}

// sessionTokenFixture captures the raw data required to reproduce a v1.1
// SessionToken fixture in any SDK. session_secret_hex is exposed only because
// these are test vectors — in real deployments the secret never leaves the
// verifier.
type sessionTokenFixture struct {
	SessionSecretHex string               `json:"session_secret_hex"`
	Token            *ratify.SessionToken `json:"token"`
	// Streamed turn inputs: the per-turn challenge the verifier should
	// accept (happy path) or reject (negative paths).
	Challenge    []byte                 `json:"challenge"`
	ChallengeAt  int64                  `json:"challenge_at"`
	ChallengeSig ratify.HybridSignature `json:"challenge_sig"`
	VerifyNow    int64                  `json:"verify_now"`
}

// streamedTurnExpected is the VerifyStreamedTurn outcome a conformance
// harness must reproduce.
type streamedTurnExpected struct {
	Valid          bool     `json:"valid"`
	IdentityStatus string   `json:"identity_status"`
	HumanID        string   `json:"human_id,omitempty"`
	AgentID        string   `json:"agent_id,omitempty"`
	GrantedScope   []string `json:"granted_scope,omitempty"`
	ErrorReason    string   `json:"error_reason,omitempty"`
}

type verifyOptionsInput struct {
	RequiredScope  string              `json:"required_scope,omitempty"`
	Now            int64               `json:"now"`
	SessionContext []byte              `json:"session_context,omitempty"`
	Stream         *streamContextInput `json:"stream,omitempty"`
}

// streamContextInput is the fixture-side serialized shape of a
// ratify.StreamContext. LastSeenSeq is the verifier's persisted "last
// accepted stream_seq" — zero means no turns accepted yet, so the first valid
// bundle must carry stream_seq == 1.
type streamContextInput struct {
	StreamID    []byte `json:"stream_id"`
	LastSeenSeq int64  `json:"last_seen_seq"`
}

// verifierContextInput is the fixture-side serialized shape of a
// ratify.VerifierContext. Flat JSON so each SDK can construct its native
// VerifierContext without a rich type.
//
// InvocationsInWindowCount stubs the max_rate callback: at test time the
// harness wires a function that returns this value regardless of the
// (certID, windowS) tuple it's asked. Zero means "no invocations yet."
// Absent (nil pointer) means "do not provide a rate counter at all" —
// useful for the constraint_unverifiable path.
type verifierContextInput struct {
	CurrentLat               *vecFloat `json:"current_lat,omitempty"`
	CurrentLon               *vecFloat `json:"current_lon,omitempty"`
	CurrentAltM              *vecFloat `json:"current_alt_m,omitempty"`
	CurrentSpeedMps          *vecFloat `json:"current_speed_mps,omitempty"`
	RequestedAmount          *vecFloat `json:"requested_amount,omitempty"`
	RequestedCurrency        string    `json:"requested_currency,omitempty"`
	InvocationsInWindowCount *int      `json:"invocations_in_window_count,omitempty"`
	// Resource context (SPEC §5.16). Presence of requested_resource_id
	// implies HasResource=true in each SDK's native context.
	RequestedResourceID string `json:"requested_resource_id,omitempty"`
	RequestedPath       string `json:"requested_path,omitempty"`
}

func intPtr(v int) *int { return &v }

// vecFloat is a context number in a fixture. JSON has no NaN or infinity,
// so non-finite values are written as the strings "NaN", "Infinity" and
// "-Infinity"; every harness maps those strings back to the IEEE-754 value.
// Finite values stay ordinary JSON numbers.
type vecFloat float64

func (v vecFloat) MarshalJSON() ([]byte, error) {
	f := float64(v)
	switch {
	case math.IsNaN(f):
		return []byte(`"NaN"`), nil
	case math.IsInf(f, 1):
		return []byte(`"Infinity"`), nil
	case math.IsInf(f, -1):
		return []byte(`"-Infinity"`), nil
	}
	return json.Marshal(f)
}

func f64(v float64) *vecFloat { x := vecFloat(v); return &x }

func boolPtr(v bool) *bool { return &v }

// ============================================================================
// Helpers for shaping the expected VerifyResult block
// ============================================================================

func buildVerifyFixture(
	name, desc string,
	entities []entity,
	chain []ratify.DelegationCert,
	bundle *ratify.ProofBundle,
	opts ratify.VerifyOptions,
) *fixture {
	// Capture signable bytes for each cert in the chain so implementers can
	// cross-check their canonical serialization without reverse-engineering it.
	signBytes := make([]string, len(chain))
	for i := range chain {
		b, err := ratify.DelegationSignBytes(&chain[i])
		if err != nil {
			panic(err)
		}
		signBytes[i] = hex.EncodeToString(b)
	}

	challengeBytes := ratify.ChallengeSignBytesWithStream(bundle.Challenge, bundle.ChallengeAt, bundle.SessionContext, bundle.StreamID, bundle.StreamSeq)

	// Run the actual verifier so the expected VerifyResult matches real behavior.
	// If a fixture's expected result differs from Verify() output, that's a bug
	// in the fixture setup or in the verifier — either way we want to see it.
	result := ratify.Verify(bundle, opts)

	optsCapture := &verifyOptionsInput{
		RequiredScope:  opts.RequiredScope,
		Now:            opts.Now.Unix(),
		SessionContext: opts.SessionContext,
	}
	if opts.Stream != nil {
		optsCapture.Stream = &streamContextInput{
			StreamID:    opts.Stream.StreamID,
			LastSeenSeq: opts.Stream.LastSeenSeq,
		}
	}

	return &fixture{
		Name:            name,
		Description:     desc,
		ProtocolVersion: ratify.ProtocolVersion,
		Kind:            "verify",
		Entities:        entities,
		Timestamps: map[string]int64{
			"verifier_now": opts.Now.Unix(),
			"challenge_at": bundle.ChallengeAt,
		},
		ChallengeHex: hex.EncodeToString(bundle.Challenge),
		CertChain:    chain,
		Bundle:       bundle,
		Expected: expectedBlock{
			DelegationSignBytesHex: signBytes,
			ChallengeSignBytesHex:  hex.EncodeToString(challengeBytes),
			VerifyOptions:          optsCapture,
			VerifyResult:           &result,
		},
	}
}

// ============================================================================
// Verify-kind fixtures (17)
// ============================================================================

func genHappyPathDepth1() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000001",
		human, agent,
		[]string{ratify.ScopeMeetingAttend, ratify.ScopeMeetingSpeak},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("happy_path_depth_1")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildVerifyFixture(
		"happy_path_depth_1",
		"Depth-1 delegation: human grants meeting:attend + meeting:speak to agent. "+
			"Required scope meeting:attend is satisfied. All signatures and the "+
			"fresh challenge verify.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeMeetingAttend, Now: unixTime(fixtureNow)},
	)
}

func genSessionBoundChallenge() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000022",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("session_bound_challenge")
	sessionContext := deterministicSessionContext("session_bound_challenge")
	bundle := buildSessionBoundBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow, sessionContext)

	return buildVerifyFixture(
		"session_bound_challenge",
		"v1.1 session-bound challenge: ProofBundle.session_context is included "+
			"in the challenge signing bytes and must match VerifyOptions.SessionContext.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{
			RequiredScope:  ratify.ScopeMeetingAttend,
			Now:            unixTime(fixtureNow),
			SessionContext: sessionContext,
		},
	)
}

// genStreamBoundFirstTurn covers the v1.1 stream-binding happy path: first
// turn of a stream carries stream_id + stream_seq=1, verifier tracks
// LastSeenSeq=0 (no turns yet), signature verifies over the stream-extended
// challenge bytes, verifier accepts.
func genStreamBoundFirstTurn() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000024",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("stream_bound_first_turn")
	streamID := deterministicStreamID("stream_bound_first_turn")
	bundle := buildStreamBoundBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow, streamID, 1)

	return buildVerifyFixture(
		"stream_bound_first_turn",
		"v1.1 stream-binding happy path: first turn of a stream (stream_seq=1, "+
			"LastSeenSeq=0). stream_id and stream_seq are included in the "+
			"challenge signing bytes; verifier accepts and returns "+
			"authorized_agent.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{
			RequiredScope: ratify.ScopeMeetingAttend,
			Now:           unixTime(fixtureNow),
			Stream:        &ratify.StreamContext{StreamID: streamID, LastSeenSeq: 0},
		},
	)
}

// genStreamBoundNextTurn covers the in-progress stream path: a later turn
// (stream_seq=5) with the verifier's tracked LastSeenSeq=4 — the sequence
// increments exactly by one, so the verifier accepts.
func genStreamBoundNextTurn() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000025",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("stream_bound_next_turn")
	streamID := deterministicStreamID("stream_bound_next_turn")
	bundle := buildStreamBoundBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow, streamID, 5)

	return buildVerifyFixture(
		"stream_bound_next_turn",
		"v1.1 stream-binding mid-stream: stream_seq=5 with verifier's "+
			"LastSeenSeq=4. Increment is exactly one, so the verifier accepts. "+
			"Proves the happy-path sequencing rule across implementations.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{
			RequiredScope: ratify.ScopeMeetingAttend,
			Now:           unixTime(fixtureNow),
			Stream:        &ratify.StreamContext{StreamID: streamID, LastSeenSeq: 4},
		},
	)
}

// genRejectStreamReplay covers the stream replay path: bundle carries a
// stream_seq the verifier has already recorded. Rejected with
// stream_seq_replay.
func genRejectStreamReplay() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000026",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("reject_stream_replay")
	streamID := deterministicStreamID("reject_stream_replay")
	// Bundle carries stream_seq=3; verifier has already recorded LastSeenSeq=3.
	// A proxy replaying a recorded turn sees this path.
	bundle := buildStreamBoundBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow, streamID, 3)

	return buildVerifyFixture(
		"reject_stream_replay",
		"SECURITY: stream_seq=3 already recorded by the verifier (LastSeenSeq=3). "+
			"A replay of a previously-accepted turn must be rejected with "+
			"identity_status=invalid and error_reason starting stream_seq_replay.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{
			RequiredScope: ratify.ScopeMeetingAttend,
			Now:           unixTime(fixtureNow),
			Stream:        &ratify.StreamContext{StreamID: streamID, LastSeenSeq: 3},
		},
	)
}

// genRejectStreamSeqSkip covers the stream-skip path: bundle jumps ahead of
// the verifier's expected next seq. Rejected with stream_seq_skip.
func genRejectStreamSeqSkip() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000027",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("reject_stream_seq_skip")
	streamID := deterministicStreamID("reject_stream_seq_skip")
	// Verifier expects next = 3 (LastSeenSeq=2); bundle carries seq=5.
	bundle := buildStreamBoundBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow, streamID, 5)

	return buildVerifyFixture(
		"reject_stream_seq_skip",
		"SECURITY: stream_seq=5 with LastSeenSeq=2 skips the expected next=3. "+
			"An omitted or reordered turn is treated as a break in stream "+
			"integrity and rejected with error_reason starting stream_seq_skip.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{
			RequiredScope: ratify.ScopeMeetingAttend,
			Now:           unixTime(fixtureNow),
			Stream:        &ratify.StreamContext{StreamID: streamID, LastSeenSeq: 2},
		},
	)
}

// genRejectStreamIDMismatch covers the cross-stream replay path: bundle
// carries stream_id=A but the verifier's tracked stream_id=B. The signature
// would verify only on the exact bytes the agent signed, but identity_status
// still has to clearly name the mismatch so audits know a bundle from stream
// A was presented to a verifier tracking stream B.
func genRejectStreamIDMismatch() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000028",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("reject_stream_id_mismatch")
	bundleStreamID := deterministicStreamID("reject_stream_id_mismatch:bundle")
	verifierStreamID := deterministicStreamID("reject_stream_id_mismatch:verifier")
	bundle := buildStreamBoundBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow, bundleStreamID, 1)

	return buildVerifyFixture(
		"reject_stream_id_mismatch",
		"SECURITY: bundle carries stream_id=A but verifier is tracking stream_id=B. "+
			"Rejected with identity_status=invalid and error_reason "+
			"stream_id_mismatch before sequence or signature checks.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{
			RequiredScope: ratify.ScopeMeetingAttend,
			Now:           unixTime(fixtureNow),
			Stream:        &ratify.StreamContext{StreamID: verifierStreamID, LastSeenSeq: 0},
		},
	)
}

// genRejectStreamContextUnverifiable covers the asymmetric path where the
// bundle declares itself stream-bound but the verifier has no stream context
// to compare against. Fail-closed.
func genRejectStreamContextUnverifiable() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000029",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("reject_stream_context_unverifiable")
	streamID := deterministicStreamID("reject_stream_context_unverifiable")
	bundle := buildStreamBoundBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow, streamID, 1)

	return buildVerifyFixture(
		"reject_stream_context_unverifiable",
		"SECURITY: bundle carries stream_id/stream_seq but the verifier did not "+
			"supply a StreamContext. A verifier that cannot reconstruct stream "+
			"state has no way to detect replay/skip and MUST fail closed with "+
			"stream_context_unverifiable.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{
			RequiredScope: ratify.ScopeMeetingAttend,
			Now:           unixTime(fixtureNow),
		},
	)
}

// genRejectChallengeForwarding is the dedicated fixture for ROADMAP 3.6
// (challenge forwarding by a malicious verifier). The attack: malicious
// verifier V_mal forwards a challenge from legitimate verifier V_leg to the
// agent, the agent signs it with V_mal's session_context (since the agent
// believes it is authenticating to V_mal), then V_mal presents the resulting
// bundle back to V_leg. V_leg reconstructs its own session_context, which
// differs from V_mal's, so the signature over
// (challenge || ts || V_mal_context) does NOT verify against V_leg's
// expected (challenge || ts || V_leg_context). Defense: session_context
// binding from v1.1 §2.1.
func genRejectChallengeForwarding() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-00000000002b",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("reject_challenge_forwarding")
	// Agent signs with V_mal's session context (the verifier the agent
	// believes it is talking to).
	vMalContext := deterministicSessionContext("reject_challenge_forwarding:v_mal")
	bundle := buildSessionBoundBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow, vMalContext)

	// V_leg reconstructs its own session context — differs from V_mal's.
	vLegContext := deterministicSessionContext("reject_challenge_forwarding:v_leg")

	return buildVerifyFixture(
		"reject_challenge_forwarding",
		"SECURITY (ROADMAP 3.6): challenge forwarding by a malicious verifier. "+
			"V_mal forwards V_leg's challenge to the agent; the agent signs it "+
			"with V_mal's session_context. V_mal presents the bundle to V_leg. "+
			"V_leg reconstructs its own session_context, which differs, so the "+
			"challenge signature fails verification. Defense: v1.1 session "+
			"binding (§5.8, §6.4.2) ensures a bundle signed for one verifier "+
			"cannot authenticate at another. Rejected with "+
			"session_context_mismatch.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{
			RequiredScope:  ratify.ScopeMeetingAttend,
			Now:            unixTime(fixtureNow),
			SessionContext: vLegContext,
		},
	)
}

func genRejectSessionContextMismatch() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000023",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("reject_session_context_mismatch")
	sessionContext := deterministicSessionContext("reject_session_context_mismatch")
	verifierContext := deterministicSessionContext("reject_session_context_mismatch:other-verifier")
	bundle := buildSessionBoundBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow, sessionContext)

	return buildVerifyFixture(
		"reject_session_context_mismatch",
		"v1.1 session binding rejects a bundle whose session_context does not "+
			"match the verifier-reconstructed context.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{
			RequiredScope:  ratify.ScopeMeetingAttend,
			Now:            unixTime(fixtureNow),
			SessionContext: verifierContext,
		},
	)
}

func genHappyPathDepth2() *fixture {
	human := newEntity("human_root", 0x01)
	intermediate := newEntity("intermediate", 0x03)
	agent := newEntity("agent", 0x02)

	// cert[1]: human -> intermediate with meeting:*
	// cert[1]: human -> intermediate. Parent of a sub-delegation, so must
	// explicitly grant identity:delegate (SPEC §9.1, verify.go sub-delegation
	// gate).
	cert1 := buildCert(
		"00000000-0000-0000-0000-000000000002",
		human, intermediate,
		[]string{"meeting:*", ratify.ScopeIdentityDelegate},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	// cert[0]: intermediate -> agent, narrowed to meeting:attend
	cert0 := buildCert(
		"00000000-0000-0000-0000-000000000003",
		intermediate, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)

	challenge := deterministicChallenge("happy_path_depth_2")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert0, cert1}, challenge, fixtureNow)

	return buildVerifyFixture(
		"happy_path_depth_2",
		"Depth-2 delegation: human -> intermediate (meeting:*) -> agent (meeting:attend). "+
			"Effective scope = intersection = {meeting:attend}. Verifier requires "+
			"meeting:attend; passes.",
		[]entity{human, intermediate, agent},
		[]ratify.DelegationCert{cert0, cert1},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeMeetingAttend, Now: unixTime(fixtureNow)},
	)
}

func genHappyPathDepth3() *fixture {
	human := newEntity("human_root", 0x01)
	org := newEntity("org", 0x04)
	dept := newEntity("dept", 0x05)
	agent := newEntity("agent", 0x02)

	// Every non-root parent in a multi-hop chain must carry identity:delegate
	// (SPEC §9.1 sensitive scope; verify.go sub-delegation gate). Org
	// delegates to dept; dept delegates to agent.
	cert2 := buildCert( // human -> org
		"00000000-0000-0000-0000-000000000004",
		human, org,
		[]string{"meeting:*", "comms:*", ratify.ScopeIdentityDelegate},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	cert1 := buildCert( // org -> dept (drops comms; keeps delegate for dept to issue cert0)
		"00000000-0000-0000-0000-000000000005",
		org, dept,
		[]string{"meeting:*", ratify.ScopeIdentityDelegate},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	cert0 := buildCert( // dept -> agent (narrows to meeting:attend)
		"00000000-0000-0000-0000-000000000006",
		dept, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)

	challenge := deterministicChallenge("happy_path_depth_3")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert0, cert1, cert2}, challenge, fixtureNow)

	return buildVerifyFixture(
		"happy_path_depth_3",
		"Depth-3 delegation at maximum chain depth. Each level narrows the scope; "+
			"effective = {meeting:attend}. Verifier requires meeting:attend; passes.",
		[]entity{human, org, dept, agent},
		[]ratify.DelegationCert{cert0, cert1, cert2},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeMeetingAttend, Now: unixTime(fixtureNow)},
	)
}

func genScopeNarrowingDepth2Escalation() *fixture {
	human := newEntity("human_root", 0x01)
	intermediate := newEntity("intermediate", 0x03)
	agent := newEntity("agent", 0x02)

	// cert[1]: human grants meeting:attend + identity:delegate (so the
	// intermediate CAN sub-delegate — we want the scope-escalation gate,
	// not the sub-delegation gate, to fire).
	cert1 := buildCert(
		"00000000-0000-0000-0000-000000000007",
		human, intermediate,
		[]string{ratify.ScopeMeetingAttend, ratify.ScopeIdentityDelegate},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	// cert[0]: intermediate attempts to grant files:write (NEVER received
	// from its parent, so it does not appear in the effective intersection).
	cert0 := buildCert(
		"00000000-0000-0000-0000-000000000008",
		intermediate, agent,
		[]string{ratify.ScopeFilesWrite},
		fixtureIssuedAt, fixtureExpiresAt,
	)

	challenge := deterministicChallenge("scope_narrowing_depth_2_escalation")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert0, cert1}, challenge, fixtureNow)

	return buildVerifyFixture(
		"reject_scope_escalation_depth_2",
		"SECURITY: depth-2 chain where intermediate is authorized to sub-delegate "+
			"(identity:delegate on parent) but attempts to grant files:write despite "+
			"only receiving meeting:attend. Effective scope = intersection = "+
			"{meeting:attend}. Required scope files:write must be rejected with "+
			"identity_status=scope_denied.",
		[]entity{human, intermediate, agent},
		[]ratify.DelegationCert{cert0, cert1},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeFilesWrite, Now: unixTime(fixtureNow)},
	)
}

func genRejectSensitiveWildcard() *fixture {
	human := newEntity("human_root", 0x01)
	intermediate := newEntity("intermediate", 0x03)
	agent := newEntity("agent", 0x02)

	// Parent cert grants meeting:* + identity:delegate so the intermediate
	// is authorized to sub-delegate. This isolates the scope check: the
	// verifier rejects the cert NOT because sub-delegation is blocked but
	// because meeting:record is sensitive and meeting:* does not expand to
	// include it — so the effective intersection is empty of meeting:record.
	cert1 := buildCert(
		"00000000-0000-0000-0000-000000000009",
		human, intermediate,
		[]string{"meeting:*", ratify.ScopeIdentityDelegate},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	cert0 := buildCert(
		"00000000-0000-0000-0000-000000000017",
		intermediate, agent,
		[]string{ratify.ScopeMeetingRecord}, // sensitive — cannot ride meeting:*
		fixtureIssuedAt, fixtureExpiresAt,
	)

	challenge := deterministicChallenge("reject_sensitive_wildcard")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert0, cert1}, challenge, fixtureNow)

	return buildVerifyFixture(
		"reject_sensitive_wildcard",
		"SECURITY: sensitive scope meeting:record cannot ride meeting:* at the "+
			"parent level. Parent cert explicitly grants identity:delegate so the "+
			"sub-delegation gate passes; the rejection is due to scope-intersection "+
			"semantics (wildcards never expand to sensitive members). Verifier rejects "+
			"with identity_status=scope_denied.",
		[]entity{human, intermediate, agent},
		[]ratify.DelegationCert{cert0, cert1},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeMeetingRecord, Now: unixTime(fixtureNow)},
	)
}

func genRejectExpired() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-00000000000b",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureNow-7200, // issued 2h ago
		fixtureNow-3600, // expired 1h ago
	)
	challenge := deterministicChallenge("reject_expired")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildVerifyFixture(
		"reject_expired",
		"Expired cert: ExpiresAt is in the past relative to verifier_now. Must be "+
			"rejected with identity_status=expired.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{Now: unixTime(fixtureNow)},
	)
}

func genRejectNotYetValid() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-00000000000c",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureNow+3600, // issued in the future
		fixtureNow+7200,
	)
	challenge := deterministicChallenge("reject_not_yet_valid")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildVerifyFixture(
		"reject_not_yet_valid",
		"Cert with IssuedAt > verifier_now. Not yet valid — rejected.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{Now: unixTime(fixtureNow)},
	)
}

func genRejectStaleChallenge() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-00000000000d",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("reject_stale_challenge")
	// Challenge signed >300s before verifier_now
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow-600)

	return buildVerifyFixture(
		"reject_stale_challenge",
		"Challenge signed 600s ago; exceeds ChallengeWindowSeconds (300). "+
			"Must be rejected as stale.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{Now: unixTime(fixtureNow)},
	)
}

func genRejectFutureChallenge() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-00000000000e",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("reject_future_challenge")
	// Challenge signed 60s in the future — clock skew beyond tolerance
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow+60)

	return buildVerifyFixture(
		"reject_future_challenge",
		"Challenge signed with a timestamp in the verifier's future. Negative "+
			"challenge age indicates clock skew or forgery — rejected.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{Now: unixTime(fixtureNow)},
	)
}

func genRejectTamperedScope() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-00000000000f",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	// Tamper: escalate scope after signature was produced
	cert.Scope = append(cert.Scope, ratify.ScopeMeetingRecord)

	challenge := deterministicChallenge("reject_tampered_scope")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildVerifyFixture(
		"reject_tampered_scope",
		"Attacker appends meeting:record to cert.Scope AFTER the signature was "+
			"produced. Canonical signing bytes no longer match; signature fails to "+
			"verify. Rejected with bad_signature.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{Now: unixTime(fixtureNow)},
	)
}

func genRejectTamperedExpiry() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000010",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	// Tamper: extend expiry far into the future
	cert.ExpiresAt = fixtureExpiresAt + 1000000

	challenge := deterministicChallenge("reject_tampered_expiry")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildVerifyFixture(
		"reject_tampered_expiry",
		"Attacker extends cert.ExpiresAt after signing. Signature fails to verify. "+
			"Rejected.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{Now: unixTime(fixtureNow)},
	)
}

func genRejectWrongKey() *fixture {
	human := newEntity("human_root", 0x01)
	imposter := newEntity("imposter", 0x0a)
	agent := newEntity("agent", 0x02)

	// Build a cert that CLAIMS to be issued by `human` but is signed by `imposter`.
	cert := ratify.DelegationCert{
		CertID:        "00000000-0000-0000-0000-000000000011",
		Version:       ratify.ProtocolVersion,
		IssuerID:      human.ID,        // claims human
		IssuerPubKey:  human.PublicKey, // claims human's pubkey
		SubjectID:     agent.ID,
		SubjectPubKey: agent.PublicKey,
		Scope:         []string{ratify.ScopeMeetingAttend},
		IssuedAt:      fixtureIssuedAt,
		ExpiresAt:     fixtureExpiresAt,
	}
	// Sign with the IMPOSTER's key instead of human's
	if err := ratify.IssueDelegation(&cert, imposter.priv); err != nil {
		panic(err)
	}

	challenge := deterministicChallenge("reject_wrong_key")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildVerifyFixture(
		"reject_wrong_key",
		"Cert claims issuer=human but is signed by a different private key. "+
			"Signature does not verify against the declared issuer pubkey. Rejected.",
		[]entity{human, imposter, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{Now: unixTime(fixtureNow)},
	)
}

func genRejectBrokenChain() *fixture {
	human := newEntity("human_root", 0x01)
	intermediate := newEntity("intermediate", 0x03)
	other := newEntity("other_entity", 0x0b)
	agent := newEntity("agent", 0x02)

	// cert[1]: human -> intermediate (correct)
	cert1 := buildCert(
		"00000000-0000-0000-0000-000000000012",
		human, intermediate,
		[]string{"meeting:*"},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	// cert[0]: OTHER -> agent (issuer.ID does NOT match cert[1].SubjectID)
	cert0 := buildCert(
		"00000000-0000-0000-0000-000000000013",
		other, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)

	challenge := deterministicChallenge("reject_broken_chain")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert0, cert1}, challenge, fixtureNow)

	return buildVerifyFixture(
		"reject_broken_chain",
		"Chain linkage broken: cert[0].IssuerID (other) does not match cert[1].SubjectID "+
			"(intermediate). Rejected with broken_chain.",
		[]entity{human, intermediate, other, agent},
		[]ratify.DelegationCert{cert0, cert1},
		&bundle,
		ratify.VerifyOptions{Now: unixTime(fixtureNow)},
	)
}

func genRejectKeyMismatch() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	otherAgent := newEntity("other_agent", 0x0c)

	cert := buildCert(
		"00000000-0000-0000-0000-000000000014",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("reject_key_mismatch")
	// Build bundle claiming otherAgent's ID/pubkey but cert is for `agent`.
	otherSig, err := ratify.SignChallenge(challenge, fixtureNow, otherAgent.priv)
	if err != nil {
		panic(err)
	}
	bundle := ratify.ProofBundle{
		AgentID:      otherAgent.ID,
		AgentPubKey:  otherAgent.PublicKey,
		Delegations:  []ratify.DelegationCert{cert},
		Challenge:    challenge,
		ChallengeAt:  fixtureNow,
		ChallengeSig: otherSig,
	}

	return buildVerifyFixture(
		"reject_key_mismatch",
		"ProofBundle.AgentPubKey does not match cert[0].SubjectPubKey. An agent is "+
			"trying to present a cert that was not issued to it. Rejected with key_mismatch.",
		[]entity{human, agent, otherAgent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{Now: unixTime(fixtureNow)},
	)
}

func genRejectBadChallengeSig() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000015",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("reject_bad_challenge_sig")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)
	// Corrupt both components of the hybrid challenge signature (last byte of each).
	bundle.ChallengeSig.Ed25519[len(bundle.ChallengeSig.Ed25519)-1] ^= 0xFF
	bundle.ChallengeSig.MLDSA65[len(bundle.ChallengeSig.MLDSA65)-1] ^= 0xFF

	return buildVerifyFixture(
		"reject_bad_challenge_sig",
		"Challenge signature tampered (last byte flipped). Agent liveness proof "+
			"fails to verify. Rejected with bad_challenge_sig.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{Now: unixTime(fixtureNow)},
	)
}

// genRejectEd25519OnlyCorrupted proves the hybrid both-must-verify guarantee:
// ML-DSA-65 component is valid but Ed25519 component is corrupted. The
// verifier MUST reject — a valid post-quantum signature alone is insufficient.
func genRejectEd25519OnlyCorrupted() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-00000000002c",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	// Corrupt ONLY the Ed25519 component of the delegation cert signature.
	// ML-DSA-65 remains valid. The verifier must still reject.
	cert.Signature.Ed25519[len(cert.Signature.Ed25519)-1] ^= 0xFF

	challenge := deterministicChallenge("reject_ed25519_only_corrupted")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildVerifyFixture(
		"reject_ed25519_only_corrupted",
		"SECURITY (hybrid guarantee): delegation cert has a valid ML-DSA-65 "+
			"signature but a corrupted Ed25519 signature. Both components MUST "+
			"verify for the hybrid signature to be accepted. A valid post-quantum "+
			"component alone is insufficient. Rejected with bad_signature.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{Now: unixTime(fixtureNow)},
	)
}

// genRejectMLDSA65OnlyCorrupted proves the other half of the hybrid guarantee:
// Ed25519 component is valid but ML-DSA-65 component is corrupted. The
// verifier MUST reject — a valid classical signature alone is insufficient.
func genRejectMLDSA65OnlyCorrupted() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-00000000002d",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	// Corrupt ONLY the ML-DSA-65 component of the delegation cert signature.
	// Ed25519 remains valid. The verifier must still reject.
	cert.Signature.MLDSA65[len(cert.Signature.MLDSA65)-1] ^= 0xFF

	challenge := deterministicChallenge("reject_mldsa65_only_corrupted")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildVerifyFixture(
		"reject_mldsa65_only_corrupted",
		"SECURITY (hybrid guarantee): delegation cert has a valid Ed25519 "+
			"signature but a corrupted ML-DSA-65 signature. Both components MUST "+
			"verify for the hybrid signature to be accepted. A valid classical "+
			"component alone is insufficient — this is what provides quantum "+
			"resistance. Rejected with bad_signature.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{Now: unixTime(fixtureNow)},
	)
}

// buildDelegationLadder constructs a chain of `depth` certs from human root
// to agent, with every non-leaf grant carrying identity:delegate so the
// ONLY property under test is depth. Certs are returned leaf-first
// ([leaf, ..., root]) as ProofBundle.Delegations expects. Cert IDs are
// certIDBase+i (hex) from the root downward.
func buildDelegationLadder(depth int, certIDBase int, seedBase byte) ([]entity, []ratify.DelegationCert, entity) {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	entities := []entity{human}

	// Intermediate levels, root side first: level_<depth-1> .. level_1.
	intermediates := make([]entity, depth-1)
	for i := range intermediates {
		level := depth - 1 - i
		intermediates[i] = newEntity(fmt.Sprintf("level_%d", level), seedBase+byte(i))
		entities = append(entities, intermediates[i])
	}
	entities = append(entities, agent)

	certs := make([]ratify.DelegationCert, depth) // leaf-first
	prev := human
	for i := 0; i < depth; i++ {
		certID := fmt.Sprintf("00000000-0000-0000-0000-%012x", certIDBase+i)
		var subject entity
		scope := []string{"meeting:*", ratify.ScopeIdentityDelegate}
		if i == depth-1 {
			subject = agent
			scope = []string{ratify.ScopeMeetingAttend}
		} else {
			subject = intermediates[i]
		}
		cert := buildCert(certID, prev, subject, scope, fixtureIssuedAt, fixtureExpiresAt)
		certs[depth-1-i] = cert
		prev = subject
	}
	return entities, certs, agent
}

func genRejectChainTooDeep() *fixture {
	// Depth 9 exceeds MaxDelegationChainDepth=8. Every intermediate carries
	// identity:delegate so depth is the only reason this rejects.
	entities, certs, agent := buildDelegationLadder(9, 0x32, 0x20)

	challenge := deterministicChallenge("reject_chain_too_deep")
	bundle := buildBundle(agent, certs, challenge, fixtureNow)

	return buildVerifyFixture(
		"reject_chain_too_deep",
		"Nine-cert chain exceeds MaxDelegationChainDepth=8. Rejected before any "+
			"signature work is done. Every intermediate grants identity:delegate, "+
			"so depth is the only failing property.",
		entities,
		certs,
		&bundle,
		ratify.VerifyOptions{Now: unixTime(fixtureNow)},
	)
}

func genChainDepth8Accept() *fixture {
	// Depth 8 is exactly the ceiling: a well-formed chain at maximum depth
	// verifies. Every intermediate grants identity:delegate.
	entities, certs, agent := buildDelegationLadder(8, 0x40, 0x50)

	challenge := deterministicChallenge("chain_depth_8_accept")
	bundle := buildBundle(agent, certs, challenge, fixtureNow)

	return buildVerifyFixture(
		"chain_depth_8_accept",
		"Well-formed eight-cert chain at exactly MaxDelegationChainDepth=8, "+
			"every hop explicitly granting identity:delegate. Verifies as "+
			"authorized_agent with the leaf's narrowed scope.",
		entities,
		certs,
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeMeetingAttend, Now: unixTime(fixtureNow)},
	)
}

func genRevocationMiddleCert() *fixture {
	human := newEntity("human_root", 0x01)
	intermediate := newEntity("intermediate", 0x03)
	agent := newEntity("agent", 0x02)

	// Parent cert grants identity:delegate so the intermediate is
	// authorized to sub-delegate. We want the revocation check to be the
	// reason this fixture rejects, not the sub-delegation gate.
	cert1 := buildCert(
		"00000000-0000-0000-0000-00000000001a",
		human, intermediate,
		[]string{"meeting:*", ratify.ScopeIdentityDelegate},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	cert0 := buildCert(
		"00000000-0000-0000-0000-00000000001b",
		intermediate, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("revocation_middle_cert")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert0, cert1}, challenge, fixtureNow)

	revokedCertID := cert1.CertID // revoke the intermediate cert

	// Capture signable bytes
	signBytes := make([]string, 2)
	for i, c := range []ratify.DelegationCert{cert0, cert1} {
		b, _ := ratify.DelegationSignBytes(&c)
		signBytes[i] = hex.EncodeToString(b)
	}
	challengeSignHex := hex.EncodeToString(ratify.ChallengeSignBytesWithStream(bundle.Challenge, bundle.ChallengeAt, bundle.SessionContext, bundle.StreamID, bundle.StreamSeq))

	opts := ratify.VerifyOptions{
		Now:       unixTime(fixtureNow),
		IsRevoked: func(certID string) bool { return certID == revokedCertID },
	}
	result := ratify.Verify(&bundle, opts)

	return &fixture{
		Name: "revocation_middle_cert",
		Description: "Chain of depth 2; intermediate cert (cert_id=" + revokedCertID +
			") is revoked. Entire chain must be rejected with identity_status=revoked.",
		ProtocolVersion: ratify.ProtocolVersion,
		Kind:            "verify",
		Entities:        []entity{human, intermediate, agent},
		Timestamps: map[string]int64{
			"verifier_now": fixtureNow,
			"challenge_at": bundle.ChallengeAt,
		},
		ChallengeHex: hex.EncodeToString(bundle.Challenge),
		CertChain:    []ratify.DelegationCert{cert0, cert1},
		Bundle:       &bundle,
		Expected: expectedBlock{
			DelegationSignBytesHex: signBytes,
			ChallengeSignBytesHex:  challengeSignHex,
			VerifyOptions: &verifyOptionsInput{
				RequiredScope: "",
				Now:           fixtureNow,
			},
			VerifyResult: &result,
		},
	}
}

// ============================================================================
// v1.x addition fixtures — no-expiry sentinel + presence:represent
// ============================================================================

// genNoExpiryCert pins the no-expiry sentinel: a cert with
// ExpiresAt == NoExpirySentinel (4070908799 = 2099-12-31 23:59:59 UTC) is a
// valid, verifiable cert. Implementations must accept it and must treat the
// sentinel as "no expiry (until revoked)" in display and policy evaluation,
// not as a literal 2099 expiry.
func genNoExpiryCert() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000040",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, ratify.NoExpirySentinel,
	)
	challenge := deterministicChallenge("no_expiry_cert")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildVerifyFixture(
		"no_expiry_cert",
		"No-expiry sentinel: expires_at = 4070908799 (2099-12-31 23:59:59 UTC) "+
			"means \"no expiry (until revoked)\" — see SPEC §5.7. The bundle "+
			"verifies normally; revocation is the sole termination mechanism. "+
			"Implementations MUST NOT display or policy-evaluate the sentinel "+
			"as a real 2099 expiry.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeMeetingAttend, Now: unixTime(fixtureNow)},
	)
}

// genPresenceRepresentAllowed pins the presence:represent happy path. The
// cert grants presence:represent alongside an explicit identity:prove —
// presence:represent does NOT imply identity:prove; both are granted
// explicitly when both are needed.
func genPresenceRepresentAllowed() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000041",
		human, agent,
		[]string{ratify.ScopePresenceRepresent, ratify.ScopeIdentityProve},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("presence_represent_allowed")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildVerifyFixture(
		"presence_represent_allowed",
		"presence:represent (sensitive): the agent is authorized to attend and "+
			"interact as a direct representative of the principal. Granted "+
			"explicitly alongside identity:prove — there is no scope implication. "+
			"Verifiers accepting this scope are expected to surface the "+
			"representation relationship to other participants (platform "+
			"policy; SPEC §9.1).",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopePresenceRepresent, Now: unixTime(fixtureNow)},
	)
}

// genRejectPresenceSensitiveWildcard pins — as a full verify-kind rejection —
// that there is deliberately NO presence:* wildcard: presence:represent is
// sensitive, sensitive scopes never ride wildcards, and it is the domain's
// only member. "presence:*" is therefore not in the vocabulary at all, and
// the verifier rejects the cert as malformed with invalid_scope (SPEC §9,
// §10 step 7.a2) before any effective-scope arithmetic.
func genRejectPresenceSensitiveWildcard() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000042",
		human, agent,
		[]string{"presence:*"},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("reject_presence_sensitive_wildcard")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildVerifyFixture(
		"reject_presence_sensitive_wildcard",
		"SECURITY: there is deliberately no presence:* wildcard — "+
			"presence:represent is sensitive, sensitive scopes are never "+
			"introduced by wildcard expansion, and it is the domain's only "+
			"member. \"presence:*\" is therefore not in the vocabulary at all, "+
			"and the verifier rejects the cert as malformed with invalid_scope "+
			"(SPEC §9: scopes that are not canonical, not a wildcard, and not "+
			"a custom: extension MUST be rejected) — before any effective-scope "+
			"arithmetic. Representation must always be granted explicitly.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopePresenceRepresent, Now: unixTime(fixtureNow)},
	)
}

// genRejectUnknownScopeCert pins the verifier-layer counterpart of the
// reject_unknown_scope scope fixture: a signed cert granting a scope that is
// not canonical, not a wildcard, and not a custom: extension is rejected as
// malformed with invalid_scope (SPEC §9, §10 step 7.a2) before any
// effective-scope arithmetic. Unlike reject_presence_sensitive_wildcard
// (wildcard-shaped unknown), this covers the generic unknown-string case.
func genRejectUnknownScopeCert() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-000000000043",
		human, agent,
		[]string{"pretend:unknown:scope", ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("reject_unknown_scope_cert")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildVerifyFixture(
		"reject_unknown_scope_cert",
		"SECURITY: a signed cert granting a scope outside the vocabulary "+
			"(\"pretend:unknown:scope\" — not canonical, not a wildcard, not a "+
			"custom: extension) is rejected as malformed with invalid_scope "+
			"(SPEC §9, §10 step 7.a2) before any effective-scope arithmetic — "+
			"even though the cert also grants a valid scope and the required "+
			"scope (meeting:attend) is that valid scope. Invalid vocabulary "+
			"anywhere in a cert poisons the whole cert, fail-closed. This is "+
			"the verify-layer counterpart of the reject_unknown_scope scope "+
			"fixture, which pins that ExpandScopes alone does not validate.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeMeetingAttend, Now: unixTime(fixtureNow)},
	)
}

// ============================================================================
// Scope-kind fixture
// ============================================================================

func genWildcardExpansionMeeting() *fixture {
	input := []string{"meeting:*"}
	expanded := ratify.ExpandScopes(input)
	sort.Strings(expanded) // stable output

	return &fixture{
		Name: "wildcard_expansion_meeting",
		Description: "ExpandScopes([\"meeting:*\"]) produces all non-sensitive meeting " +
			"scopes, deterministically, in sorted order. Sensitive scope meeting:record " +
			"is NOT included — it must be granted explicitly.",
		ProtocolVersion: ratify.ProtocolVersion,
		Kind:            "scope",
		ScopeInput:      input,
		Expected: expectedBlock{
			ExpandedScopes: expanded,
		},
	}
}

// ============================================================================
// Revocation-kind fixture
// ============================================================================

func genRevocationListSignatureValid() *fixture {
	human := newEntity("human_root", 0x01)
	list := &ratify.RevocationList{
		IssuerID:  human.ID,
		UpdatedAt: fixtureNow,
		RevokedCerts: []string{
			"00000000-0000-0000-0000-000000000001",
			"00000000-0000-0000-0000-000000000007",
			"00000000-0000-0000-0000-00000000001a",
		},
	}
	if err := ratify.IssueRevocationList(list, human.priv); err != nil {
		panic(err)
	}
	signBytes, _ := ratify.RevocationSignBytes(list)

	return &fixture{
		Name: "revocation_list_signature_valid",
		Description: "RevocationList signed by the human root. Implementations must " +
			"produce identical signable bytes and verify the signature against the " +
			"issuer's public key.",
		ProtocolVersion: ratify.ProtocolVersion,
		Kind:            "revocation",
		Entities:        []entity{human},
		Timestamps: map[string]int64{
			"updated_at": list.UpdatedAt,
		},
		Revocation: list,
		Expected: expectedBlock{
			RevocationSignBytesHex:        hex.EncodeToString(signBytes),
			RevocationSignatureEd25519Hex: hex.EncodeToString(list.Signature.Ed25519),
			RevocationSignatureMLDSA65Hex: hex.EncodeToString(list.Signature.MLDSA65),
		},
	}
}

// ============================================================================
// Key-rotation-kind fixtures
// ============================================================================

func genKeyRotationValid() *fixture {
	oldRoot := newEntity("old_root", 0x01)
	newRoot := newEntity("new_root", 0x06)
	stmt := ratify.KeyRotationStatement{
		Version:   ratify.ProtocolVersion,
		OldID:     oldRoot.ID,
		OldPubKey: oldRoot.PublicKey,
		NewID:     newRoot.ID,
		NewPubKey: newRoot.PublicKey,
		RotatedAt: fixtureNow,
		Reason:    "routine",
	}
	if err := ratify.IssueKeyRotationStatement(&stmt, oldRoot.priv, newRoot.priv); err != nil {
		panic(fmt.Errorf("sign key rotation: %w", err))
	}
	signBytes, err := ratify.KeyRotationSignBytes(&stmt)
	if err != nil {
		panic(err)
	}
	verifyErr := ratify.VerifyKeyRotationStatement(&stmt)

	return &fixture{
		Name: "key_rotation_valid",
		Description: "v1.1 key rotation: old root endorses new root and new root " +
			"proves possession. Both signatures verify over identical canonical bytes.",
		ProtocolVersion: ratify.ProtocolVersion,
		Kind:            "key_rotation",
		Entities:        []entity{oldRoot, newRoot},
		Timestamps: map[string]int64{
			"rotated_at": stmt.RotatedAt,
		},
		KeyRotation: &stmt,
		Expected: expectedBlock{
			KeyRotationSignBytesHex:           hex.EncodeToString(signBytes),
			KeyRotationSignatureOldEd25519Hex: hex.EncodeToString(stmt.SignatureOld.Ed25519),
			KeyRotationSignatureOldMLDSA65Hex: hex.EncodeToString(stmt.SignatureOld.MLDSA65),
			KeyRotationSignatureNewEd25519Hex: hex.EncodeToString(stmt.SignatureNew.Ed25519),
			KeyRotationSignatureNewMLDSA65Hex: hex.EncodeToString(stmt.SignatureNew.MLDSA65),
			KeyRotationVerifyOK:               boolPtr(verifyErr == nil),
		},
	}
}

func genRejectKeyRotationTampered() *fixture {
	oldRoot := newEntity("old_root", 0x01)
	newRoot := newEntity("new_root", 0x06)
	stmt := ratify.KeyRotationStatement{
		Version:   ratify.ProtocolVersion,
		OldID:     oldRoot.ID,
		OldPubKey: oldRoot.PublicKey,
		NewID:     newRoot.ID,
		NewPubKey: newRoot.PublicKey,
		RotatedAt: fixtureNow,
		Reason:    "routine",
	}
	if err := ratify.IssueKeyRotationStatement(&stmt, oldRoot.priv, newRoot.priv); err != nil {
		panic(fmt.Errorf("sign key rotation: %w", err))
	}
	stmt.Reason = "device_lost"
	signBytes, err := ratify.KeyRotationSignBytes(&stmt)
	if err != nil {
		panic(err)
	}
	verifyErr := ratify.VerifyKeyRotationStatement(&stmt)
	errReason := ""
	if verifyErr != nil {
		errReason = verifyErr.Error()
	}

	return &fixture{
		Name: "reject_key_rotation_tampered",
		Description: "SECURITY: key rotation reason is changed after signing. " +
			"Canonical signing bytes no longer match both signatures, so verification rejects.",
		ProtocolVersion: ratify.ProtocolVersion,
		Kind:            "key_rotation",
		Entities:        []entity{oldRoot, newRoot},
		Timestamps: map[string]int64{
			"rotated_at": stmt.RotatedAt,
		},
		KeyRotation: &stmt,
		Expected: expectedBlock{
			KeyRotationSignBytesHex: hex.EncodeToString(signBytes),
			KeyRotationVerifyOK:     boolPtr(verifyErr == nil),
			KeyRotationErrorReason:  errReason,
		},
	}
}

// ============================================================================
// Tamper helper variants — already covered by genRejectTampered* generators.
// The reject_unknown_scope fixture is shipped as a scope fixture because the
// protocol's behavior on unknown scopes is about vocabulary, not chain verify.
// ============================================================================

func genRejectUnknownScope() *fixture {
	input := []string{"pretend:unknown:scope"}
	expanded := ratify.ExpandScopes(input) // will just pass through the unknown string

	return &fixture{
		Name: "reject_unknown_scope",
		Description: "ValidateScopes rejects a scope that is not in the canonical " +
			"vocabulary and not a custom: extension (see SPEC.md §9). ExpandScopes " +
			"passes the unknown string through (no wildcard match), and ValidateScopes " +
			"returns an error. Implementations must treat such scopes as invalid " +
			"before issuing a delegation. For app-specific scopes, use the custom: " +
			"prefix (e.g. custom:acme:inventory:read) — those are accepted.",
		ProtocolVersion: ratify.ProtocolVersion,
		Kind:            "scope",
		ScopeInput:      input,
		Expected: expectedBlock{
			ExpandedScopes: expanded, // pass-through; validation is a separate call
		},
	}
}

// ============================================================================
// Constraint-bearing fixtures (P0-2 — first-class Constraint semantics)
// ============================================================================

// buildConstraintFixture is buildVerifyFixture with a serialized
// VerifierContext attached so harnesses can feed the right context into their
// native Verify call.
func buildConstraintFixture(
	name, desc string,
	entities []entity,
	chain []ratify.DelegationCert,
	bundle *ratify.ProofBundle,
	opts ratify.VerifyOptions,
	ctxCapture *verifierContextInput,
) *fixture {
	fx := buildVerifyFixture(name, desc, entities, chain, bundle, opts)
	fx.VerifierContext = ctxCapture
	return fx
}

func genConstraintGeoCircleInside() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	// Golden Gate Park-ish, 500m radius; participant is at the center.
	geo := ratify.Constraint{
		Type:    ratify.ConstraintGeoCircle,
		Lat:     37.7694,
		Lon:     -122.4862,
		RadiusM: 500,
	}
	cert := buildCertWithConstraints(
		"00000000-0000-0000-0000-00000000000e",
		human, agent,
		[]string{ratify.ScopePhysicalEnter},
		[]ratify.Constraint{geo},
		fixtureIssuedAt, fixtureExpiresAt,
	)

	challenge := deterministicChallenge("constraint_geo_circle_inside")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	ctx := ratify.VerifierContext{
		CurrentLat: 37.7694, CurrentLon: -122.4862, HasLocation: true,
	}
	return buildConstraintFixture(
		"constraint_geo_circle_inside",
		"Cert bears a geo_circle constraint (500m radius) and the caller-supplied "+
			"VerifierContext places the agent at the center. Verifier accepts the "+
			"chain and returns granted_scope including physical:enter.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopePhysicalEnter, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{
			CurrentLat: f64(ctx.CurrentLat),
			CurrentLon: f64(ctx.CurrentLon),
		},
	)
}

func genConstraintGeoCircleOutside() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	geo := ratify.Constraint{
		Type:    ratify.ConstraintGeoCircle,
		Lat:     37.7694,
		Lon:     -122.4862,
		RadiusM: 500,
	}
	cert := buildCertWithConstraints(
		"00000000-0000-0000-0000-00000000000f",
		human, agent,
		[]string{ratify.ScopePhysicalEnter},
		[]ratify.Constraint{geo},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("constraint_geo_circle_outside")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	// Position ~5km away from the geofence center — well outside 500m.
	ctx := ratify.VerifierContext{
		CurrentLat: 37.82, CurrentLon: -122.43, HasLocation: true,
	}
	return buildConstraintFixture(
		"constraint_geo_circle_outside",
		"Same geo_circle cert as constraint_geo_circle_inside, but the caller's "+
			"location is outside the 500m radius. Verifier rejects the chain with "+
			"identity_status invalid and reason constraint_denied.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopePhysicalEnter, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{
			CurrentLat: f64(ctx.CurrentLat),
			CurrentLon: f64(ctx.CurrentLon),
		},
	)
}

func genConstraintTimeWindowDenied() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	// 09:00-17:00 Los Angeles local. fixtureNow = 2027-01-15 08:00 UTC =
	// 00:00 America/Los_Angeles — outside the window.
	timeC := ratify.Constraint{
		Type:  ratify.ConstraintTimeWindow,
		Start: "09:00",
		End:   "17:00",
		TZ:    "America/Los_Angeles",
	}
	cert := buildCertWithConstraints(
		"00000000-0000-0000-0000-000000000010",
		human, agent,
		[]string{ratify.ScopeInfrastructureMonitor},
		[]ratify.Constraint{timeC},
		fixtureIssuedAt, fixtureExpiresAt,
	)

	challenge := deterministicChallenge("constraint_time_window_denied")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	ctx := ratify.VerifierContext{} // time-window ignores location
	return buildConstraintFixture(
		"constraint_time_window_denied",
		"Cert bears a time_window constraint (09:00–17:00 America/Los_Angeles). "+
			"Verifier's current time is 08:00 UTC = midnight Los Angeles — outside "+
			"the window. Verifier rejects with constraint_denied. Exercises IANA "+
			"timezone handling and the non-wrapping window path.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeInfrastructureMonitor, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{},
	)
}

func genConstraintMaxAmountExceeds() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	amt := ratify.Constraint{
		Type:      ratify.ConstraintMaxAmount,
		MaxAmount: 5000,
		Currency:  "USD",
	}
	cert := buildCertWithConstraints(
		"00000000-0000-0000-0000-000000000011",
		human, agent,
		[]string{ratify.ScopePaymentsSend},
		[]ratify.Constraint{amt},
		fixtureIssuedAt, fixtureExpiresAt,
	)

	challenge := deterministicChallenge("constraint_max_amount_exceeds")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	// Requested $10,000 USD — exceeds max $5,000.
	ctx := ratify.VerifierContext{
		RequestedAmount:   10000,
		RequestedCurrency: "USD",
		HasAmount:         true,
	}
	return buildConstraintFixture(
		"constraint_max_amount_exceeds",
		"Cert caps payments at 5000 USD. Verifier's context reports a requested "+
			"transaction of 10000 USD. Rejected with constraint_denied. Exercises "+
			"both currency matching and amount bound.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopePaymentsSend, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{
			RequestedAmount:   f64(ctx.RequestedAmount),
			RequestedCurrency: ctx.RequestedCurrency,
		},
	)
}

// constraint_geo_polygon_inside — exercises the ray-casting check with a
// simple rectangle polygon; caller position is inside.
func genConstraintGeoPolygonInside() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	// ~1km square near the Presidio, SF.
	poly := ratify.Constraint{
		Type: ratify.ConstraintGeoPolygon,
		Points: [][2]float64{
			{37.7860, -122.4740},
			{37.7860, -122.4640},
			{37.7960, -122.4640},
			{37.7960, -122.4740},
		},
	}
	cert := buildCertWithConstraints(
		"00000000-0000-0000-0000-000000000012",
		human, agent,
		[]string{ratify.ScopePhysicalEnter},
		[]ratify.Constraint{poly},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("constraint_geo_polygon_inside")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	ctx := ratify.VerifierContext{CurrentLat: 37.7910, CurrentLon: -122.4680, HasLocation: true}
	return buildConstraintFixture(
		"constraint_geo_polygon_inside",
		"geo_polygon (4-point rectangle) constraint with the participant "+
			"positioned inside. Exercises ray-casting inclusion.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopePhysicalEnter, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{CurrentLat: f64(ctx.CurrentLat), CurrentLon: f64(ctx.CurrentLon)},
	)
}

// constraint_geo_bbox_denied — bounding box with participant outside.
func genConstraintGeoBBoxDenied() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	bbox := ratify.Constraint{
		Type:   ratify.ConstraintGeoBBox,
		MinLat: 37.70, MinLon: -122.50,
		MaxLat: 37.80, MaxLon: -122.40,
	}
	cert := buildCertWithConstraints(
		"00000000-0000-0000-0000-000000000013",
		human, agent,
		[]string{ratify.ScopePhysicalEnter},
		[]ratify.Constraint{bbox},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("constraint_geo_bbox_denied")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	// Oakland-ish, outside the SF bbox.
	ctx := ratify.VerifierContext{CurrentLat: 37.80, CurrentLon: -122.25, HasLocation: true}
	return buildConstraintFixture(
		"constraint_geo_bbox_denied",
		"geo_bbox with participant outside the longitude bound. Rejected.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopePhysicalEnter, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{CurrentLat: f64(ctx.CurrentLat), CurrentLon: f64(ctx.CurrentLon)},
	)
}

// constraint_geo_bbox_antimeridian_inside — Pacific-Rim bbox that wraps
// the 180° meridian. MinLon=170, MaxLon=-170 defines "from 170°E through
// 180 to -170°W" (i.e., MinLon > MaxLon by convention marks wrapping).
// A participant at lon=175 is inside. Exercises the wrap-aware branch
// of the geo_bbox longitude check and forces all SDKs to implement it
// identically, or cross-SDK conformance fails.
func genConstraintGeoBBoxAntimeridianInside() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	bbox := ratify.Constraint{
		Type:   ratify.ConstraintGeoBBox,
		MinLat: -20.0, MinLon: 170.0,
		MaxLat: 20.0, MaxLon: -170.0, // MinLon > MaxLon → wraps 180°
	}
	cert := buildCertWithConstraints(
		"00000000-0000-0000-0000-00000000001a",
		human, agent,
		[]string{ratify.ScopePhysicalEnter},
		[]ratify.Constraint{bbox},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("constraint_geo_bbox_antimeridian_inside")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	// Mid-Pacific, lon=175 — inside the wrapped bbox.
	ctx := ratify.VerifierContext{CurrentLat: 0.0, CurrentLon: 175.0, HasLocation: true}
	return buildConstraintFixture(
		"constraint_geo_bbox_antimeridian_inside",
		"geo_bbox spans the 180° meridian (MinLon=170, MaxLon=-170). The "+
			"caller is at lon=175 — inside the wrapped band. Verifier must "+
			"accept. Exercises the MinLon>MaxLon wrap-aware branch "+
			"(SPEC §5.7.2). Proves cross-SDK parity on anti-meridian handling.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopePhysicalEnter, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{CurrentLat: f64(ctx.CurrentLat), CurrentLon: f64(ctx.CurrentLon)},
	)
}

// constraint_time_window_wrap_inside — wrap-across-midnight path. Window is
// 22:00–06:00 Asia/Tokyo, participant is at 03:00 Tokyo time.
// fixtureNow = 2027-01-15 08:00 UTC = 2027-01-15 17:00 Tokyo (JST UTC+9).
// So at fixtureNow Tokyo is 17:00 — OUTSIDE the 22:00-06:00 window.
// For an inside fixture we need Tokyo local to be in [22:00,23:59] or
// [00:00,06:00]. Pick verifier_now_override to land Tokyo at 03:00 —
// that's 2027-01-15 18:00 UTC = 1800054000.
func genConstraintTimeWindowWrapInside() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	timeC := ratify.Constraint{
		Type:  ratify.ConstraintTimeWindow,
		Start: "22:00",
		End:   "06:00",
		TZ:    "Asia/Tokyo",
	}
	cert := buildCertWithConstraints(
		"00000000-0000-0000-0000-000000000014",
		human, agent,
		[]string{ratify.ScopeInfrastructureMonitor},
		[]ratify.Constraint{timeC},
		fixtureIssuedAt, fixtureExpiresAt,
	)

	challenge := deterministicChallenge("constraint_time_window_wrap_inside")
	// Tokyo 03:00 = UTC 18:00 on the same day.
	// fixtureNow=1800000000 is 2027-01-15 08:00 UTC. 18:00 UTC that day is
	// fixtureNow + 10h.
	const verifierNow int64 = 1800000000 + 10*3600
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, verifierNow)

	return buildConstraintFixture(
		"constraint_time_window_wrap_inside",
		"time_window spanning 22:00–06:00 Asia/Tokyo. The verifier's current "+
			"time is 18:00 UTC = 03:00 JST — inside the wrapped window. "+
			"Exercises the wrapping-window branch of time_window evaluation.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeInfrastructureMonitor, Now: unixTime(verifierNow)},
		&verifierContextInput{},
	)
}

// genTimeWindowCase builds constraint_time_window_<name> from the shared
// cross-SDK case table (internal/timewindowcases), which the v2
// verifier-ordering corpus also uses. The cert is valid from an hour before
// the case instant, and the challenge is signed at that instant. Generation
// fails if the reference verifier disagrees with the table.
func genTimeWindowCase(index int, c timewindowcases.Case) *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	name := "constraint_time_window_" + c.Name
	cert := buildCertWithConstraints(
		fmt.Sprintf("00000000-0000-0000-0001-%012x", index),
		human, agent,
		[]string{ratify.ScopeInfrastructureMonitor},
		[]ratify.Constraint{{Type: ratify.ConstraintTimeWindow, Start: c.Start, End: c.End, TZ: c.TZ}},
		c.Now-3600, c.Now+82800,
	)
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, deterministicChallenge(name), c.Now)
	fx := buildConstraintFixture(
		name,
		fmt.Sprintf("time_window %s-%s %q: %s.", c.Start, c.End, c.TZ, c.Description),
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeInfrastructureMonitor, Now: unixTime(c.Now)},
		&verifierContextInput{},
	)
	got := fx.Expected.VerifyResult
	switch {
	case c.Allowed && !c.UnknownZone && got.Valid:
	case !c.Allowed && !got.Valid && got.IdentityStatus == ratify.IdentityStatusConstraintDenied &&
		strings.Contains(got.ErrorReason, "unknown timezone") == c.UnknownZone:
	default:
		panic(fmt.Errorf("%s: reference verifier returned valid=%v %s %q, which disagrees with the case table",
			name, got.Valid, got.IdentityStatus, got.ErrorReason))
	}
	return fx
}

// constraint_max_speed_mps_denied — exceeds speed limit.
func genConstraintMaxSpeedDenied() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	// Vehicle capped at 15 m/s (~54 km/h).
	speedC := ratify.Constraint{
		Type:   ratify.ConstraintMaxSpeedMps,
		MaxMps: 15.0,
	}
	cert := buildCertWithConstraints(
		"00000000-0000-0000-0000-000000000015",
		human, agent,
		[]string{ratify.ScopeVehicleOperate},
		[]ratify.Constraint{speedC},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("constraint_max_speed_mps_denied")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	// Reporting 22 m/s (~79 km/h) — over the limit.
	ctx := ratify.VerifierContext{CurrentSpeedMps: 22.0, HasSpeed: true}
	return buildConstraintFixture(
		"constraint_max_speed_mps_denied",
		"max_speed_mps cap at 15. Context reports 22. Rejected with "+
			"constraint_denied. Exercises the speed-bound path.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeVehicleOperate, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{CurrentSpeedMps: f64(ctx.CurrentSpeedMps)},
	)
}

// constraint_geo_circle_equator_origin — proves the zero-as-absence fix.
// A geo_circle centered at lat=0, lon=0 (Gulf of Guinea) must emit those
// zero values explicitly, not omit them. If any SDK silently drops zero-
// valued kind-relevant fields, the canonical bytes drift and the
// signature fails. This fixture would break immediately under the old
// omitempty-everywhere behavior.
func genConstraintGeoCircleEquatorOrigin() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	geo := ratify.Constraint{
		Type:    ratify.ConstraintGeoCircle,
		Lat:     0, // equator — intentionally zero
		Lon:     0, // prime meridian — intentionally zero
		RadiusM: 50000,
	}
	cert := buildCertWithConstraints(
		"00000000-0000-0000-0000-000000000019",
		human, agent,
		[]string{ratify.ScopePhysicalEnter},
		[]ratify.Constraint{geo},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("constraint_geo_circle_equator_origin")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	// Caller is 10km north of (0,0) — still inside the 50km radius.
	ctx := ratify.VerifierContext{CurrentLat: 0.09, CurrentLon: 0, HasLocation: true}
	return buildConstraintFixture(
		"constraint_geo_circle_equator_origin",
		"Regression fixture for the zero-as-absence fix (P1-8). Cert carries "+
			"a geo_circle centered at lat=0, lon=0 — the one location where "+
			"the old omitempty-based canonical emission would silently drop "+
			"lat and lon from the signed bytes, causing cross-SDK signature "+
			"drift. The canonical shape must emit lat:0, lon:0 explicitly.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopePhysicalEnter, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{CurrentLat: f64(ctx.CurrentLat), CurrentLon: f64(ctx.CurrentLon)},
	)
}

// constraint_unknown_denied — a cert carries a Constraint whose `type`
// is not in the v1 canonical set. Verifiers MUST fail closed with
// identity_status=constraint_unknown rather than silently ignore the
// constraint. This fixture forces the new status so cross-SDK parity is
// actually proven, not merely claimed.
func genConstraintUnknownDenied() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	// Synthesize a Constraint whose Type is not in the ConstraintType
	// canonical set. v1 rejects any unknown tag; v1.1 may promote this
	// shape to canonical but until then it must fail-closed.
	unknown := ratify.Constraint{
		Type: ratify.ConstraintType("this_kind_does_not_exist_yet"),
	}
	cert := buildCertWithConstraints(
		"00000000-0000-0000-0000-000000000018",
		human, agent,
		[]string{ratify.ScopePhysicalEnter},
		[]ratify.Constraint{unknown},
		fixtureIssuedAt, fixtureExpiresAt,
	)

	challenge := deterministicChallenge("constraint_unknown_denied")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildConstraintFixture(
		"constraint_unknown_denied",
		"Cert carries a Constraint whose type is not in the v1 canonical "+
			"vocabulary. Verifier MUST fail with "+
			"identity_status=constraint_unknown (SPEC §5.9). Prevents a "+
			"verifier silently ignoring an unfamiliar constraint that a "+
			"future version could treat as enforced.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopePhysicalEnter, Now: unixTime(fixtureNow)},
		&verifierContextInput{},
	)
}

// constraint_max_rate_denied — rate limit exceeded. The fixture ships a
// pre-computed invocation count that harnesses wire into a stub counter.
func genConstraintMaxRateDenied() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	rate := ratify.Constraint{
		Type:    ratify.ConstraintMaxRate,
		Count:   5,
		WindowS: 300,
	}
	cert := buildCertWithConstraints(
		"00000000-0000-0000-0000-000000000016",
		human, agent,
		[]string{ratify.ScopePaymentsSend},
		[]ratify.Constraint{rate},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("constraint_max_rate_denied")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	// Pretend the agent has already exercised this cert 5 times in the last
	// 300s — hitting the cap. Fail-closed on rate.
	count := 5
	ctx := ratify.VerifierContext{
		InvocationsInWindow: func(_ string, _ int64) int { return count },
	}
	return buildConstraintFixture(
		"constraint_max_rate_denied",
		"max_rate capped at 5 invocations per 300s. Harness-supplied counter "+
			"returns 5 (at cap). Rejected with constraint_denied.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopePaymentsSend, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{InvocationsInWindowCount: intPtr(count)},
	)
}

// ============================================================================
// Sub-delegation fixtures (P0-1 — identity:delegate enforcement)
// ============================================================================

func genSubDelegationAllowed() *fixture {
	human := newEntity("human_root", 0x01)
	intermediate := newEntity("intermediate", 0x03)
	agent := newEntity("agent", 0x02)

	// Human → intermediate, granting meeting:attend AND identity:delegate
	// so the intermediate is authorized to sub-delegate.
	cert1 := buildCert(
		"00000000-0000-0000-0000-00000000000a",
		human, intermediate,
		[]string{ratify.ScopeMeetingAttend, ratify.ScopeIdentityDelegate},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	// Intermediate → agent, passing on meeting:attend.
	cert0 := buildCert(
		"00000000-0000-0000-0000-00000000000b",
		intermediate, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)

	challenge := deterministicChallenge("sub_delegation_allowed")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert0, cert1}, challenge, fixtureNow)

	return buildVerifyFixture(
		"sub_delegation_allowed",
		"Depth-2 chain where the intermediate explicitly holds identity:delegate. "+
			"The human granted both meeting:attend and identity:delegate to the "+
			"intermediate, so the cert intermediate → agent is authorized. Verifier "+
			"accepts the proof for required scope meeting:attend.",
		[]entity{human, intermediate, agent},
		[]ratify.DelegationCert{cert0, cert1},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeMeetingAttend, Now: unixTime(fixtureNow)},
	)
}

func genSubDelegationDenied() *fixture {
	human := newEntity("human_root", 0x01)
	intermediate := newEntity("intermediate", 0x03)
	agent := newEntity("agent", 0x02)

	// Human → intermediate, granting meeting:attend but NOT identity:delegate.
	// The intermediate can exercise meeting:attend itself but must not
	// sub-delegate — the verifier rejects the chain.
	cert1 := buildCert(
		"00000000-0000-0000-0000-00000000000c",
		human, intermediate,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	cert0 := buildCert(
		"00000000-0000-0000-0000-00000000000d",
		intermediate, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)

	challenge := deterministicChallenge("sub_delegation_denied")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert0, cert1}, challenge, fixtureNow)

	return buildVerifyFixture(
		"sub_delegation_denied",
		"Depth-2 chain where the intermediate does NOT hold identity:delegate. "+
			"Sub-delegation is a separately-granted privilege (SPEC §9.1) and its "+
			"absence must cause the verifier to reject the chain with status invalid "+
			"and reason delegation_not_authorized.",
		[]entity{human, intermediate, agent},
		[]ratify.DelegationCert{cert0, cert1},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeMeetingAttend, Now: unixTime(fixtureNow)},
	)
}

// ============================================================================
// Revocation-push fixtures (ROADMAP 2.4 — push-based revocation)
// ============================================================================

func genRevocationPushValid() *fixture {
	human := newEntity("human_root", 0x01)
	push := &ratify.RevocationPush{
		IssuerID: human.ID,
		SeqNo:    1,
		Entries: []string{
			"00000000-0000-0000-0000-000000000001",
			"00000000-0000-0000-0000-000000000007",
		},
		PushedAt: fixtureNow,
	}
	if err := ratify.IssueRevocationPush(push, human.priv); err != nil {
		panic(err)
	}
	signBytes, _ := ratify.RevocationPushSignBytes(push)

	return &fixture{
		Name: "revocation_push_valid",
		Description: "v1.1 revocation push: issuer sends a signed delta of newly " +
			"revoked cert IDs. Implementations must produce identical signable " +
			"bytes and verify the hybrid signature against the issuer's public key.",
		ProtocolVersion: ratify.ProtocolVersion,
		Kind:            "revocation_push",
		Entities:        []entity{human},
		Timestamps: map[string]int64{
			"pushed_at": push.PushedAt,
		},
		RevocationPush: push,
		Expected: expectedBlock{
			RevocationPushSignBytesHex:        hex.EncodeToString(signBytes),
			RevocationPushSignatureEd25519Hex: hex.EncodeToString(push.Signature.Ed25519),
			RevocationPushSignatureMLDSA65Hex: hex.EncodeToString(push.Signature.MLDSA65),
		},
	}
}

// ============================================================================
// Witness-entry fixture (ROADMAP 3.2 — witness append-only log shape)
// ============================================================================

func genWitnessEntryValid() *fixture {
	witness := newEntity("witness", 0x07)
	entry := &ratify.WitnessEntry{
		PrevHash:  make([]byte, 32), // genesis — all zeros
		EntryData: []byte(`{"type":"receipt","id":"tx-sample"}`),
		Timestamp: fixtureNow,
		WitnessID: witness.ID,
	}
	if err := ratify.IssueWitnessEntry(entry, witness.priv); err != nil {
		panic(err)
	}
	signBytes, _ := ratify.WitnessEntrySignBytes(entry)

	return &fixture{
		Name: "witness_entry_valid",
		Description: "v1.1 witness append-only log entry (ROADMAP 3.2). A witness " +
			"operator signs an entry linking prev_hash → entry_data → timestamp. " +
			"Implementations must produce identical signable bytes and verify the " +
			"hybrid signature against the witness operator's public key.",
		ProtocolVersion: ratify.ProtocolVersion,
		Kind:            "witness_entry",
		Entities:        []entity{witness},
		Timestamps: map[string]int64{
			"timestamp": entry.Timestamp,
		},
		WitnessEntry: entry,
		Expected: expectedBlock{
			WitnessEntrySignBytesHex:        hex.EncodeToString(signBytes),
			WitnessEntrySignatureEd25519Hex: hex.EncodeToString(entry.Signature.Ed25519),
			WitnessEntrySignatureMLDSA65Hex: hex.EncodeToString(entry.Signature.MLDSA65),
		},
	}
}

// ============================================================================
// Session-token fixtures (ROADMAP 2.3 — session cert cache)
// ============================================================================

// buildSessionTokenFixture runs a real Verify → IssueSessionToken →
// VerifyStreamedTurn pipeline with deterministic inputs, then captures the
// resulting token, challenge, signature, and expected streamed-turn outcome.
// Parameters that vary per fixture (verify time, token lifetime, whether the
// fixture mutates the token before verification) are expressed as closures.
func buildSessionTokenFixture(
	name, desc string,
	tokenLifetimeSec int64,
	verifyOffsetSec int64,
	mutateToken func(*ratify.SessionToken),
	overrideSecret []byte,
	corruptChallengeSig bool,
) *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCert(
		"00000000-0000-0000-0000-00000000002a",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	// Issue the bundle at fixtureNow so Verify passes cleanly.
	bundleChallenge := deterministicChallenge("session_token:" + name + ":bundle")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, bundleChallenge, fixtureNow)
	res := ratify.Verify(&bundle, ratify.VerifyOptions{
		Now:           time.Unix(fixtureNow, 0).UTC(),
		RequiredScope: ratify.ScopeMeetingAttend,
	})
	if !res.Valid {
		panic(fmt.Errorf("build %s: initial Verify failed: %s", name, res.ErrorReason))
	}

	secret := deterministicSessionSecret(name)
	issuedAt := fixtureNow
	validUntil := fixtureNow + tokenLifetimeSec
	token, err := ratify.IssueSessionToken(&bundle, res, "sess-"+name, issuedAt, validUntil, secret)
	if err != nil {
		panic(fmt.Errorf("build %s: IssueSessionToken: %w", name, err))
	}
	if mutateToken != nil {
		mutateToken(token)
	}

	// Capture canonical MAC-input bytes for cross-SDK byte-identicality.
	signBytes, err := ratify.SessionTokenSignBytes(token)
	if err != nil {
		panic(fmt.Errorf("build %s: SessionTokenSignBytes: %w", name, err))
	}

	// The streamed-turn challenge is signed only by the agent key (no chain).
	turnChallenge := deterministicChallenge("session_token:" + name + ":turn")
	turnAt := fixtureNow + 60 // one minute after bundle
	turnSig, err := ratify.SignChallenge(turnChallenge, turnAt, agent.priv)
	if err != nil {
		panic(fmt.Errorf("build %s: SignChallenge: %w", name, err))
	}
	if corruptChallengeSig {
		turnSig.Ed25519 = append([]byte(nil), turnSig.Ed25519...)
		turnSig.MLDSA65 = append([]byte(nil), turnSig.MLDSA65...)
		turnSig.Ed25519[len(turnSig.Ed25519)-1] ^= 0xFF
		turnSig.MLDSA65[len(turnSig.MLDSA65)-1] ^= 0xFF
	}

	verifyNow := turnAt + verifyOffsetSec
	verifierSecret := secret
	if overrideSecret != nil {
		verifierSecret = overrideSecret
	}
	result := ratify.VerifyStreamedTurn(
		token, verifierSecret, turnChallenge, turnAt, turnSig, nil, nil, 0,
		time.Unix(verifyNow, 0).UTC(),
	)

	return &fixture{
		Name:            name,
		Description:     desc,
		ProtocolVersion: ratify.ProtocolVersion,
		Kind:            "session_token",
		Entities:        []entity{human, agent},
		Timestamps: map[string]int64{
			"issued_at":   issuedAt,
			"valid_until": validUntil,
			"verify_now":  verifyNow,
		},
		CertChain: []ratify.DelegationCert{cert},
		SessionToken: &sessionTokenFixture{
			// Capture the VERIFIER's secret (what a replaying conformance
			// harness should pass to VerifyStreamedTurn), not the issuance
			// secret. For the wrong-secret fixture these differ, and the
			// replay must observe the wrong-secret failure mode.
			SessionSecretHex: hex.EncodeToString(verifierSecret),
			Token:            token,
			Challenge:        turnChallenge,
			ChallengeAt:      turnAt,
			ChallengeSig:     turnSig,
			VerifyNow:        verifyNow,
		},
		Expected: expectedBlock{
			SessionTokenSignBytesHex: hex.EncodeToString(signBytes),
			SessionTokenMACHex:       hex.EncodeToString(token.MAC),
			StreamedTurn: &streamedTurnExpected{
				Valid:          result.Valid,
				IdentityStatus: result.IdentityStatus,
				HumanID:        result.HumanID,
				AgentID:        result.AgentID,
				GrantedScope:   result.GrantedScope,
				ErrorReason:    result.ErrorReason,
			},
		},
	}
}

func genSessionTokenValid() *fixture {
	return buildSessionTokenFixture(
		"session_token_valid",
		"v1.1 session_token happy path: verifier issues a token after a full "+
			"chain verify, then VerifyStreamedTurn accepts a fresh per-turn "+
			"challenge signed only by the agent key. HMAC over canonical bytes "+
			"and challenge signature both verify.",
		/*tokenLifetimeSec*/ 30*60,
		/*verifyOffsetSec*/ 0,
		nil, nil, false,
	)
}

func genRejectSessionTokenExpired() *fixture {
	return buildSessionTokenFixture(
		"reject_session_token_expired",
		"v1.1 session_token expired: verifier's clock is past valid_until. "+
			"VerifyStreamedTurn rejects with error_reason "+
			"session_token_invalid: session_token expired.",
		/*tokenLifetimeSec*/ 30, // very short
		/*verifyOffsetSec*/ 3600, // hour later
		nil, nil, false,
	)
}

func genRejectSessionTokenTampered() *fixture {
	return buildSessionTokenFixture(
		"reject_session_token_tampered",
		"v1.1 session_token tampered: the MAC is flipped after issuance. "+
			"VerifyStreamedTurn rejects with error_reason "+
			"session_token_invalid: session_token MAC invalid.",
		30*60, 0,
		func(t *ratify.SessionToken) {
			t.MAC = append([]byte(nil), t.MAC...)
			t.MAC[0] ^= 0xFF
		},
		nil, false,
	)
}

func genRejectSessionTokenWrongSecret() *fixture {
	otherSecret := deterministicSessionSecret("reject_session_token_wrong_secret:other")
	return buildSessionTokenFixture(
		"reject_session_token_wrong_secret",
		"v1.1 session_token wrong secret: the verifier uses a different session "+
			"secret than the one used at issuance. HMAC fails and the token is "+
			"rejected before any challenge-signature work.",
		30*60, 0, nil, otherSecret, false,
	)
}

func genRejectSessionTokenBadChallengeSig() *fixture {
	return buildSessionTokenFixture(
		"reject_session_token_bad_challenge_sig",
		"v1.1 session_token challenge signature tampered: the token MAC is "+
			"valid but the per-turn challenge signature fails. "+
			"VerifyStreamedTurn rejects with bad_challenge_sig.",
		30*60, 0, nil, nil, true,
	)
}

// ============================================================================
// Transaction-receipt fixtures (ROADMAP 3.1 / 3.3 — canonical envelope)
// ============================================================================

// buildTwoPartyReceipt is the shared setup for all receipt fixtures. It
// creates a buyer and a seller, each with a valid depth-1 delegation, and
// assembles a receipt with application-level terms. Callers can mutate the
// receipt before the fixture captures expected output via the `mutate`
// closure. If `mutate` is nil, the fixture captures the unmodified receipt.
func buildTwoPartyReceipt(
	name, desc string,
	mutate func(receipt *ratify.TransactionReceipt, buyerPriv, sellerPriv ratify.HybridPrivateKey),
) *fixture {
	human := newEntity("human_root", 0x01)
	buyer := newEntity("agent", 0x02)         // re-use standard agent seed
	seller := newEntity("intermediate", 0x03) // re-use intermediate seed

	buyerCert := buildCert(
		"00000000-0000-0000-0000-000000000030",
		human, buyer,
		[]string{ratify.ScopePaymentsSend},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	sellerCert := buildCert(
		"00000000-0000-0000-0000-000000000031",
		human, seller,
		[]string{ratify.ScopeTransactSell},
		fixtureIssuedAt, fixtureExpiresAt,
	)

	buyerChallenge := deterministicChallenge("receipt:" + name + ":buyer")
	buyerBundle := buildBundle(buyer, []ratify.DelegationCert{buyerCert}, buyerChallenge, fixtureNow)
	sellerChallenge := deterministicChallenge("receipt:" + name + ":seller")
	sellerBundle := buildBundle(seller, []ratify.DelegationCert{sellerCert}, sellerChallenge, fixtureNow)

	terms := []byte(`{"resource":"gpu-a100-8x","hours":10,"currency":"USD","amount":500}`)
	receipt := &ratify.TransactionReceipt{
		Version:            ratify.ProtocolVersion,
		TransactionID:      "tx-" + name,
		CreatedAt:          fixtureNow,
		TermsSchemaURI:     "ratify://schemas/receipt/compute-purchase/v1",
		TermsCanonicalJSON: terms,
		Parties: []ratify.ReceiptParty{
			{PartyID: "party-buyer", Role: "buyer", AgentID: buyer.ID, AgentPubKey: buyer.PublicKey, ProofBundle: buyerBundle},
			{PartyID: "party-seller", Role: "seller", AgentID: seller.ID, AgentPubKey: seller.PublicKey, ProofBundle: sellerBundle},
		},
	}

	// Sign both parties.
	buyerSig, err := ratify.SignTransactionReceiptParty(receipt, "party-buyer", buyer.priv)
	if err != nil {
		panic(fmt.Errorf("buyer sign receipt %s: %w", name, err))
	}
	sellerSig, err := ratify.SignTransactionReceiptParty(receipt, "party-seller", seller.priv)
	if err != nil {
		panic(fmt.Errorf("seller sign receipt %s: %w", name, err))
	}
	receipt.PartySignatures = []ratify.ReceiptPartySignature{buyerSig, sellerSig}

	if mutate != nil {
		mutate(receipt, buyer.priv, seller.priv)
	}

	signBytes, err := ratify.TransactionReceiptSignBytes(receipt)
	if err != nil {
		panic(fmt.Errorf("receipt sign bytes %s: %w", name, err))
	}

	result := ratify.VerifyTransactionReceipt(receipt, ratify.VerifyReceiptOptions{
		Now: unixTime(fixtureNow),
	})

	return &fixture{
		Name:            name,
		Description:     desc,
		ProtocolVersion: ratify.ProtocolVersion,
		Kind:            "transaction_receipt",
		Entities:        []entity{human, buyer, seller},
		Timestamps:      map[string]int64{"created_at": fixtureNow, "verifier_now": fixtureNow},
		Receipt:         receipt,
		Expected: expectedBlock{
			ReceiptSignBytesHex: hex.EncodeToString(signBytes),
			ReceiptValid:        boolPtr(result.Valid),
			ReceiptErrorReason:  result.ErrorReason,
		},
	}
}

func genTransactionReceiptTwoPartyValid() *fixture {
	return buildTwoPartyReceipt(
		"transaction_receipt_two_party_valid",
		"v1.1 two-party receipt happy path: buyer + seller each sign the same "+
			"canonical signable over identical terms, schema URI, sorted party set, "+
			"and transaction ID. Both ProofBundles verify independently; both "+
			"party signatures verify over the atomic signable. Receipt is valid.",
		nil,
	)
}

func genRejectTransactionReceiptMissingPartySignature() *fixture {
	return buildTwoPartyReceipt(
		"reject_transaction_receipt_missing_party_signature",
		"v1.1 receipt missing seller's signature. "+
			"VerifyTransactionReceipt rejects with missing_party_signature.",
		func(r *ratify.TransactionReceipt, _, _ ratify.HybridPrivateKey) {
			r.PartySignatures = r.PartySignatures[:1] // drop seller sig
		},
	)
}

func genRejectTransactionReceiptPartyTampered() *fixture {
	return buildTwoPartyReceipt(
		"reject_transaction_receipt_party_tampered",
		"v1.1 receipt party tampered: seller's role changed after signing. "+
			"The canonical signable includes the full sorted party set, so "+
			"changing any party field invalidates every signature. "+
			"VerifyTransactionReceipt rejects with party_signature_invalid.",
		func(r *ratify.TransactionReceipt, _, _ ratify.HybridPrivateKey) {
			r.Parties[1].Role = "auditor"
		},
	)
}

func genRejectTransactionReceiptTermsTampered() *fixture {
	return buildTwoPartyReceipt(
		"reject_transaction_receipt_terms_tampered",
		"v1.1 receipt terms tampered: terms_canonical_json byte 0 is flipped "+
			"after signing. The canonical signable includes terms, so both "+
			"party signatures fail. VerifyTransactionReceipt rejects with "+
			"party_signature_invalid.",
		func(r *ratify.TransactionReceipt, _, _ ratify.HybridPrivateKey) {
			r.TermsCanonicalJSON = append([]byte(nil), r.TermsCanonicalJSON...)
			r.TermsCanonicalJSON[0] ^= 0xFF
		},
	)
}

func genRejectTransactionReceiptWrongPartyKey() *fixture {
	return buildTwoPartyReceipt(
		"reject_transaction_receipt_wrong_party_key",
		"v1.1 receipt wrong party key: seller's signature slot is signed by "+
			"the buyer's key. The seller's agent_pub_key in the party set does "+
			"not match the signing key, so verifyBoth fails. "+
			"VerifyTransactionReceipt rejects with party_signature_invalid.",
		func(r *ratify.TransactionReceipt, buyerPriv, _ ratify.HybridPrivateKey) {
			// Re-sign the seller slot with the buyer's key.
			wrongSig, err := ratify.SignTransactionReceiptParty(r, "party-seller", buyerPriv)
			if err != nil {
				panic(err)
			}
			r.PartySignatures[1] = wrongSig
		},
	)
}

// ============================================================================
// Registry + main
// ============================================================================

// ============================================================================
// resource_path constraint fixtures (SPEC §5.7.3)
// ============================================================================

const (
	fixtureRepoID      = "git:github.com/acme/widgets" // Git profile v1 normalized form
	fixtureOtherRepoID = "git:github.com/acme/other"
)

// buildResourcePathFixture is the shared shape: one cert bearing one
// resource_path constraint, verified against a caller-supplied resource
// context.
func buildResourcePathFixture(name, desc, certID string, constraint ratify.Constraint, requiredScope string, ctx ratify.VerifierContext, ctxCapture *verifierContextInput) *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	cert := buildCertWithConstraints(
		certID, human, agent,
		[]string{ratify.ScopeFilesWrite},
		[]ratify.Constraint{constraint},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge(name)
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildConstraintFixture(
		name, desc,
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: requiredScope, Now: unixTime(fixtureNow), Context: ctx},
		ctxCapture,
	)
}

func genResourcePathExactAccept() *fixture {
	c := ratify.Constraint{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/docs"}
	ctx := ratify.VerifierContext{HasResource: true, RequestedResourceID: fixtureRepoID, RequestedPath: "/docs"}
	return buildResourcePathFixture(
		"constraint_resource_path_exact_accept",
		"Cert bounds the repository to prefix /docs; the request targets the same "+
			"resource at exactly /docs. Byte-equal prefix match accepts.",
		"00000000-0000-0000-0000-000000000060",
		c, ratify.ScopeFilesWrite, ctx,
		&verifierContextInput{RequestedResourceID: fixtureRepoID, RequestedPath: "/docs"},
	)
}

func genResourcePathChildAccept() *fixture {
	c := ratify.Constraint{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/docs"}
	ctx := ratify.VerifierContext{HasResource: true, RequestedResourceID: fixtureRepoID, RequestedPath: "/docs/setup/guide.md"}
	return buildResourcePathFixture(
		"constraint_resource_path_child_accept",
		"Prefix /docs authorizes any path at or below it under segment-boundary "+
			"matching; /docs/setup/guide.md is below it and accepts.",
		"00000000-0000-0000-0000-000000000061",
		c, ratify.ScopeFilesWrite, ctx,
		&verifierContextInput{RequestedResourceID: fixtureRepoID, RequestedPath: "/docs/setup/guide.md"},
	)
}

func genResourcePathWrongResourceDenied() *fixture {
	c := ratify.Constraint{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/docs"}
	ctx := ratify.VerifierContext{HasResource: true, RequestedResourceID: fixtureOtherRepoID, RequestedPath: "/docs"}
	return buildResourcePathFixture(
		"constraint_resource_path_wrong_repo_denied",
		"The request targets a different resource than the cert authorizes. "+
			"resource_id comparison is exact byte equality; constraint_denied.",
		"00000000-0000-0000-0000-000000000062",
		c, ratify.ScopeFilesWrite, ctx,
		&verifierContextInput{RequestedResourceID: fixtureOtherRepoID, RequestedPath: "/docs"},
	)
}

func genResourcePathTextualPrefixDenied() *fixture {
	c := ratify.Constraint{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/docs"}
	ctx := ratify.VerifierContext{HasResource: true, RequestedResourceID: fixtureRepoID, RequestedPath: "/docs-old/a.md"}
	return buildResourcePathFixture(
		"constraint_resource_path_textual_prefix_denied",
		"/docs-old begins with the string /docs but is a different segment. "+
			"Matching is segment-boundary, not plain string prefix; constraint_denied.",
		"00000000-0000-0000-0000-000000000063",
		c, ratify.ScopeFilesWrite, ctx,
		&verifierContextInput{RequestedResourceID: fixtureRepoID, RequestedPath: "/docs-old/a.md"},
	)
}

func genResourcePathTraversalDenied() *fixture {
	c := ratify.Constraint{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/docs"}
	ctx := ratify.VerifierContext{HasResource: true, RequestedResourceID: fixtureRepoID, RequestedPath: "/docs/../secrets"}
	return buildResourcePathFixture(
		"constraint_resource_path_traversal_denied",
		"The requested path contains a dot-segment. Dot-segments are rejected "+
			"outright, never resolved: a supplied-but-invalid path is unacceptable "+
			"context and fails closed as constraint_denied.",
		"00000000-0000-0000-0000-000000000064",
		c, ratify.ScopeFilesWrite, ctx,
		&verifierContextInput{RequestedResourceID: fixtureRepoID, RequestedPath: "/docs/../secrets"},
	)
}

func genResourcePathMissingContext() *fixture {
	c := ratify.Constraint{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/docs"}
	return buildResourcePathFixture(
		"constraint_resource_path_missing_context",
		"The cert bears a resource_path constraint but the caller supplied no "+
			"resource context. Absent context is constraint_unverifiable, "+
			"distinct from present-but-unacceptable context (constraint_denied).",
		"00000000-0000-0000-0000-000000000065",
		c, ratify.ScopeFilesWrite, ratify.VerifierContext{},
		&verifierContextInput{},
	)
}

func genResourcePathWholeResourceAccept() *fixture {
	c := ratify.Constraint{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID}
	ctx := ratify.VerifierContext{HasResource: true, RequestedResourceID: fixtureRepoID, RequestedPath: "/anything/at/all.txt"}
	return buildResourcePathFixture(
		"constraint_resource_path_whole_resource_accept",
		"Absent path_prefix authorizes the entire named resource: absence — "+
			"never the empty string — is the sole encoding of whole-resource "+
			"authorization, and any path on the matching resource accepts.",
		"00000000-0000-0000-0000-000000000066",
		c, ratify.ScopeFilesWrite, ctx,
		&verifierContextInput{RequestedResourceID: fixtureRepoID, RequestedPath: "/anything/at/all.txt"},
	)
}

func genResourcePathPercentLiteralAccept() *fixture {
	c := ratify.Constraint{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/docs"}
	ctx := ratify.VerifierContext{HasResource: true, RequestedResourceID: fixtureRepoID, RequestedPath: "/docs/%2e%2e/notes.md"}
	return buildResourcePathFixture(
		"constraint_resource_path_percent_literal_accept",
		"Percent-encoding does not exist inside the path model: %2e%2e is a "+
			"literal seven-character segment under /docs, not a dot-segment. The "+
			"path is at or below the authorized prefix and accepts. No component "+
			"may percent-decode a constructed path during or after matching.",
		"00000000-0000-0000-0000-000000000067",
		c, ratify.ScopeFilesWrite, ctx,
		&verifierContextInput{RequestedResourceID: fixtureRepoID, RequestedPath: "/docs/%2e%2e/notes.md"},
	)
}

func genResourcePathRootPrefixAccept() *fixture {
	c := ratify.Constraint{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/"}
	ctx := ratify.VerifierContext{HasResource: true, RequestedResourceID: fixtureRepoID, RequestedPath: "/src/main.go"}
	return buildResourcePathFixture(
		"constraint_resource_path_root_prefix_accept",
		"The root prefix / matches every valid path on the named resource.",
		"00000000-0000-0000-0000-000000000068",
		c, ratify.ScopeFilesWrite, ctx,
		&verifierContextInput{RequestedResourceID: fixtureRepoID, RequestedPath: "/src/main.go"},
	)
}

func genResourcePathTrailingSlashAccept() *fixture {
	// The signed prefix carries a trailing slash; comparison trims at most
	// one trailing slash on each side, so /docs/ authorizes exactly what
	// /docs authorizes.
	c := ratify.Constraint{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/docs/"}
	ctx := ratify.VerifierContext{HasResource: true, RequestedResourceID: fixtureRepoID, RequestedPath: "/docs"}
	return buildResourcePathFixture(
		"constraint_resource_path_trailing_slash_accept",
		"The signed path_prefix is /docs/ and the request targets /docs. A "+
			"trailing slash is trimmed before comparison (except the root path), "+
			"so the two are byte-equal after trimming and the request accepts.",
		"00000000-0000-0000-0000-000000000069",
		c, ratify.ScopeFilesWrite, ctx,
		&verifierContextInput{RequestedResourceID: fixtureRepoID, RequestedPath: "/docs"},
	)
}

func genResourcePathChainNarrowingAccept() *fixture {
	human := newEntity("human_root", 0x01)
	intermediate := newEntity("intermediate", 0x03)
	agent := newEntity("agent", 0x02)

	parent := buildCertWithConstraints(
		"00000000-0000-0000-0000-00000000006a",
		human, intermediate,
		[]string{ratify.ScopeFilesWrite, ratify.ScopeIdentityDelegate},
		[]ratify.Constraint{{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/src"}},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	child := buildCertWithConstraints(
		"00000000-0000-0000-0000-00000000006b",
		intermediate, agent,
		[]string{ratify.ScopeFilesWrite},
		[]ratify.Constraint{{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/src/security"}},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("constraint_resource_path_chain_narrowing_accept")
	bundle := buildBundle(agent, []ratify.DelegationCert{child, parent}, challenge, fixtureNow)

	ctx := ratify.VerifierContext{HasResource: true, RequestedResourceID: fixtureRepoID, RequestedPath: "/src/security/x.go"}
	return buildConstraintFixture(
		"constraint_resource_path_chain_narrowing_accept",
		"Root grants /src; the child narrows to /src/security. Constraint "+
			"evaluation is conjunctive across the chain, so the request must "+
			"satisfy every hop simultaneously — /src/security/x.go does, and "+
			"nested prefixes reduce to the narrowest under AND.",
		[]entity{human, intermediate, agent},
		[]ratify.DelegationCert{child, parent},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeFilesWrite, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{RequestedResourceID: fixtureRepoID, RequestedPath: "/src/security/x.go"},
	)
}

func genResourcePathChildBroaderAccept() *fixture {
	human := newEntity("human_root", 0x01)
	intermediate := newEntity("intermediate", 0x03)
	agent := newEntity("agent", 0x02)

	// Inverse of chain_narrowing: the ROOT grants the narrower /src/security,
	// and the child claims the BROADER /src. A broader child cannot widen —
	// the request must still satisfy the root's /src/security — but the set
	// IS satisfiable when the request lies under both. This locks the
	// corrected SPEC §5.7.3 algebra: broader-same-resource is not
	// "unsatisfiable", it simply gains nothing.
	parent := buildCertWithConstraints(
		"00000000-0000-0000-0000-000000000070",
		human, intermediate,
		[]string{ratify.ScopeFilesWrite, ratify.ScopeIdentityDelegate},
		[]ratify.Constraint{{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/src/security"}},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	child := buildCertWithConstraints(
		"00000000-0000-0000-0000-000000000071",
		intermediate, agent,
		[]string{ratify.ScopeFilesWrite},
		[]ratify.Constraint{{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/src"}},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("constraint_resource_path_child_broader_accept")
	bundle := buildBundle(agent, []ratify.DelegationCert{child, parent}, challenge, fixtureNow)

	ctx := ratify.VerifierContext{HasResource: true, RequestedResourceID: fixtureRepoID, RequestedPath: "/src/security/a.go"}
	return buildConstraintFixture(
		"constraint_resource_path_child_broader_accept",
		"Root grants the narrower /src/security; the child claims the broader "+
			"/src. Conjunctive evaluation keeps the effective bound at the "+
			"narrower parent prefix, so the request /src/security/a.go — which "+
			"lies under BOTH — is authorized. A broader child prefix on the same "+
			"resource cannot widen authority, but the pair is satisfiable, not "+
			"unsatisfiable (SPEC §5.7.3).",
		[]entity{human, intermediate, agent},
		[]ratify.DelegationCert{child, parent},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeFilesWrite, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{RequestedResourceID: fixtureRepoID, RequestedPath: "/src/security/a.go"},
	)
}

func genResourcePathDownstreamEscapeDenied() *fixture {
	human := newEntity("human_root", 0x01)
	intermediate := newEntity("intermediate", 0x03)
	agent := newEntity("agent", 0x02)

	parent := buildCertWithConstraints(
		"00000000-0000-0000-0000-00000000006c",
		human, intermediate,
		[]string{ratify.ScopeFilesWrite, ratify.ScopeIdentityDelegate},
		[]ratify.Constraint{{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/src"}},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	// The child claims a broader bound than its parent granted. That is not
	// an escape: the parent's constraint still applies conjunctively, so a
	// request outside /src cannot satisfy every hop.
	child := buildCertWithConstraints(
		"00000000-0000-0000-0000-00000000006d",
		intermediate, agent,
		[]string{ratify.ScopeFilesWrite},
		[]ratify.Constraint{{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/"}},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("constraint_resource_path_downstream_escape_denied")
	bundle := buildBundle(agent, []ratify.DelegationCert{child, parent}, challenge, fixtureNow)

	ctx := ratify.VerifierContext{HasResource: true, RequestedResourceID: fixtureRepoID, RequestedPath: "/etc/passwd"}
	return buildConstraintFixture(
		"constraint_resource_path_downstream_escape_denied",
		"Root grants /src; the child claims the broader prefix /. Downstream "+
			"certs can only narrow: the parent's /src constraint still evaluates "+
			"against the request, so /etc/passwd fails constraint_denied. "+
			"Downstream escape is impossible by construction.",
		[]entity{human, intermediate, agent},
		[]ratify.DelegationCert{child, parent},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeFilesWrite, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{RequestedResourceID: fixtureRepoID, RequestedPath: "/etc/passwd"},
	)
}

func genResourcePathUnsatisfiablePairDenied() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	// Externally created certificate: conforming issuance APIs reject
	// different-resource constraint pairs, but decoders MUST accept them
	// and verification MUST fail them closed. Signed with the unchecked
	// issuer to produce the shape a non-conforming issuer could emit.
	cert := ratify.DelegationCert{
		CertID:        "00000000-0000-0000-0000-00000000006e",
		Version:       ratify.ProtocolVersion,
		IssuerID:      human.ID,
		IssuerPubKey:  human.PublicKey,
		SubjectID:     agent.ID,
		SubjectPubKey: agent.PublicKey,
		Scope:         []string{ratify.ScopeFilesWrite},
		Constraints: []ratify.Constraint{
			{Type: ratify.ConstraintResourcePath, ResourceID: fixtureRepoID, PathPrefix: "/docs"},
			{Type: ratify.ConstraintResourcePath, ResourceID: fixtureOtherRepoID, PathPrefix: "/docs"},
		},
		IssuedAt:  fixtureIssuedAt,
		ExpiresAt: fixtureExpiresAt,
	}
	signCertBypassingIssuanceHygiene(&cert, human.priv)
	challenge := deterministicChallenge("constraint_resource_path_unsatisfiable_pair_denied")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	ctx := ratify.VerifierContext{HasResource: true, RequestedResourceID: fixtureRepoID, RequestedPath: "/docs"}
	return buildConstraintFixture(
		"constraint_resource_path_unsatisfiable_pair_denied",
		"An externally created cert carries resource_path constraints naming "+
			"two different resources — jointly unsatisfiable, since a single "+
			"request targets one resource. Decoders accept the cert (wire "+
			"compatibility is not conditioned on issuance hygiene); verification "+
			"fails it closed as constraint_denied.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeFilesWrite, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{RequestedResourceID: fixtureRepoID, RequestedPath: "/docs"},
	)
}

func genExtParamsUnknownDenied() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)

	// A parameterized extension constraint (SPEC §5.7.1): params is part of
	// the canonical signed bytes. A verifier with no registered evaluator
	// for the type fails closed with constraint_unknown — params does not
	// change the fail-closed default.
	ext := ratify.Constraint{
		Type: "com.example.max-sessions",
		Params: map[string]any{
			"active":     true,
			"label":      "pilot",
			"max":        int64(5),
			"note":       nil,
			"upper":      "9007199254740993", // beyond 2^53-1: travels as a decimal string
			"weights":    []any{int64(1), int64(2), int64(3)},
			"thresholds": map[string]any{"soft": int64(4), "hard": int64(5)},
		},
	}
	cert := buildCertWithConstraints(
		"00000000-0000-0000-0000-00000000006f",
		human, agent,
		[]string{ratify.ScopeMeetingAttend},
		[]ratify.Constraint{ext},
		fixtureIssuedAt, fixtureExpiresAt,
	)
	challenge := deterministicChallenge("constraint_ext_params_unknown_denied")
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)

	return buildVerifyFixture(
		"constraint_ext_params_unknown_denied",
		"An extension constraint carrying a params object spanning the full "+
			"restricted value model (null, bool, string, safe integers, a "+
			"beyond-safe-range integer as a decimal string, array, object). "+
			"The params travel inside the canonical signed bytes; a verifier "+
			"with no registered evaluator for the type still fails closed with "+
			"constraint_unknown.",
		[]entity{human, agent},
		[]ratify.DelegationCert{cert},
		&bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeMeetingAttend, Now: unixTime(fixtureNow)},
	)
}

var fixtureGenerators = []func() *fixture{
	genHappyPathDepth1,
	genSessionBoundChallenge,
	genRejectSessionContextMismatch,
	genStreamBoundFirstTurn,
	genStreamBoundNextTurn,
	genRejectStreamReplay,
	genRejectStreamSeqSkip,
	genRejectStreamIDMismatch,
	genRejectStreamContextUnverifiable,
	genRejectChallengeForwarding,
	genHappyPathDepth2,
	genHappyPathDepth3,
	genScopeNarrowingDepth2Escalation,
	genRejectSensitiveWildcard,
	genRejectExpired,
	genRejectNotYetValid,
	genRejectStaleChallenge,
	genRejectFutureChallenge,
	genRejectTamperedScope,
	genRejectTamperedExpiry,
	genRejectWrongKey,
	genRejectBrokenChain,
	genRejectKeyMismatch,
	genRejectBadChallengeSig,
	genRejectEd25519OnlyCorrupted,
	genRejectMLDSA65OnlyCorrupted,
	genRejectChainTooDeep,
	genChainDepth8Accept,
	genResourcePathExactAccept,
	genResourcePathChildAccept,
	genResourcePathWrongResourceDenied,
	genResourcePathTextualPrefixDenied,
	genResourcePathTraversalDenied,
	genResourcePathMissingContext,
	genResourcePathWholeResourceAccept,
	genResourcePathPercentLiteralAccept,
	genResourcePathRootPrefixAccept,
	genResourcePathTrailingSlashAccept,
	genResourcePathChainNarrowingAccept,
	genResourcePathChildBroaderAccept,
	genResourcePathDownstreamEscapeDenied,
	genResourcePathUnsatisfiablePairDenied,
	genExtParamsUnknownDenied,
	genRevocationMiddleCert,
	genWildcardExpansionMeeting,
	genRejectUnknownScope,
	genRevocationListSignatureValid,
	genKeyRotationValid,
	genRejectKeyRotationTampered,
	genRevocationPushValid,
	genWitnessEntryValid,
	genSessionTokenValid,
	genRejectSessionTokenExpired,
	genRejectSessionTokenTampered,
	genRejectSessionTokenWrongSecret,
	genRejectSessionTokenBadChallengeSig,
	genSubDelegationAllowed,
	genSubDelegationDenied,
	genConstraintGeoCircleInside,
	genConstraintGeoCircleOutside,
	genConstraintGeoPolygonInside,
	genConstraintGeoBBoxDenied,
	genConstraintGeoBBoxAntimeridianInside,
	genConstraintTimeWindowDenied,
	genConstraintTimeWindowWrapInside,
	genConstraintMaxAmountExceeds,
	genConstraintMaxSpeedDenied,
	genConstraintMaxRateDenied,
	genConstraintUnknownDenied,
	genConstraintGeoCircleEquatorOrigin,
	genConstraintMaxAmountNaNDenied,
	genConstraintMaxAmountNegativeInfinityDenied,
	genConstraintMaxAmountNegativeDenied,
	genConstraintMaxSpeedNaNDenied,
	genConstraintMaxSpeedInfinityDenied,
	genConstraintMaxSpeedNegativeDenied,
	genConstraintGeoBBoxNaNDenied,
	genConstraintGeoBBoxLonNaNDenied,
	genConstraintGeoBBoxAltitudeNaNDenied,
	genConstraintGeoCircleNaNDenied,
	genConstraintGeoCircleLatitudeOutOfRangeDenied,
	genConstraintGeoPolygonNaNDenied,
	genTimeWindowBadStartPlusSign,
	genTimeWindowBadStartFullWidthDigits,
	genTimeWindowBadStartNonDigitByte,
	genTimeWindowBadStartLeadingSpace,
	genTimeWindowBadStartTrailingDot,
	genConstraintCanonicalNumbers,
	genConstraintMaxAmountMissingCurrency,
	genConstraintMaxAmountAtCapAccept,
	genConstraintMaxAmountRoundingTieDenied,
	genConstraintMaxSpeedAtCapAccept,
	genConstraintMaxSpeedNegativeZeroAccept,
	genConstraintMaxSpeedHugeDenied,
	genConstraintGeoBBoxNegativeAltitudeAccept,
	genConstraintGeoCircleLongitudeOutOfRangeDenied,
	genTimeWindowBadEndHour24,
	genTimeWindowBadEndMinute60,
	genTimeWindowBadEndTrailingSpace,
	genTimeWindowBadStartAndUnknownZone,
	genConstraintGeoCircleSeventeenDigitsAccept,
	genConstraintMaxAmountBeyondSafeIntegerRejected,
	genTransactionReceiptTwoPartyValid,
	genRejectTransactionReceiptMissingPartySignature,
	genRejectTransactionReceiptPartyTampered,
	genRejectTransactionReceiptTermsTampered,
	genRejectTransactionReceiptWrongPartyKey,
	genNoExpiryCert,
	genPresenceRepresentAllowed,
	genRejectPresenceSensitiveWildcard,
	genRejectUnknownScopeCert,
	genEd25519Acceptance,
	genRejectEd25519IdentityRCert,
	genRejectEd25519IdentityAgentKey,
}

// unixTime builds a fixed-instant time.Time for use as ratify.VerifyOptions.Now.
// Using time.Unix(unix, 0).UTC() so the instant is timezone-independent.
func unixTime(unix int64) time.Time {
	return time.Unix(unix, 0).UTC()
}

func main() {
	outDir := flag.String("out", "testvectors/v1", "output directory for fixtures")
	flag.Parse()

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir %s: %v\n", *outDir, err)
		os.Exit(1)
	}

	generators := fixtureGenerators
	for i, c := range timewindowcases.Cases {
		generators = append(generators, func() *fixture { return genTimeWindowCase(i+1, c) })
	}
	written := 0
	for _, gen := range generators {
		fx := gen()
		if err := writeFixture(*outDir, fx); err != nil {
			fmt.Fprintf(os.Stderr, "write %s: %v\n", fx.Name, err)
			os.Exit(1)
		}
		fmt.Printf("  ✓ %s\n", fx.Name)
		written++
	}
	fmt.Printf("\nGenerated %d fixtures in %s\n", written, *outDir)

	// Cross-SDK byte-equivalence vectors (SPEC §17.5–§17.6). Single file,
	// outside the per-fixture-file corpus, loaded directly by every SDK's
	// conformance test.
	if err := generateCrossSDKVectors(*outDir); err != nil {
		fmt.Fprintf(os.Stderr, "generate cross_sdk_vectors.json: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("  ✓ cross_sdk_vectors.json (alpha.10 byte-equivalence corpus)\n")
}

func writeFixture(dir string, fx *fixture) error {
	data, err := json.MarshalIndent(fx, "", "  ")
	if err != nil {
		return err
	}
	for _, r := range fx.wireRewrites {
		if n := strings.Count(string(data), r.from); n != r.count {
			return fmt.Errorf("%s: wire rewrite %q matched %d times, want %d", fx.Name, r.from, n, r.count)
		}
		data = []byte(strings.ReplaceAll(string(data), r.from, r.to))
	}
	// Ensure trailing newline for POSIX-friendly diffs.
	data = append(data, '\n')
	path := filepath.Join(dir, fx.Name+".json")
	return os.WriteFile(path, data, 0o644)
}

// ============================================================================
// Non-finite and out-of-range context (GHSA-pfr2-gj44-62v6, SPEC §5.16)
// ============================================================================
//
// A NaN compares false against every bound, so a verifier written as
// "deny if value > max" lets a NaN through. Supplied context that is not a
// usable number is unacceptable, not absent: every row below must fail
// constraint_denied, never valid and never constraint_unverifiable. Each
// fixture has a sibling control in the fixtures above that proves the
// constraint is live.

var (
	nanF    = math.NaN()
	posInfF = math.Inf(1)
	negInfF = math.Inf(-1)
)

func buildContextFixture(name, desc, certID, scope string, c ratify.Constraint, ctx ratify.VerifierContext, capture *verifierContextInput) *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCertWithConstraints(certID, human, agent, []string{scope},
		[]ratify.Constraint{c}, fixtureIssuedAt, fixtureExpiresAt)
	challenge := deterministicChallenge(name)
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, challenge, fixtureNow)
	fx := buildConstraintFixture(name, desc, []entity{human, agent},
		[]ratify.DelegationCert{cert}, &bundle,
		ratify.VerifyOptions{RequiredScope: scope, Now: unixTime(fixtureNow), Context: ctx},
		capture)
	if fx.Expected.VerifyResult == nil || fx.Expected.VerifyResult.IdentityStatus != ratify.IdentityStatusConstraintDenied {
		panic(name + ": a non-finite or out-of-range context value must fail constraint_denied")
	}
	return fx
}

var (
	amountUSD100 = ratify.Constraint{Type: ratify.ConstraintMaxAmount, MaxAmount: 100, Currency: "USD"}
	speed10      = ratify.Constraint{Type: ratify.ConstraintMaxSpeedMps, MaxMps: 10}
	bboxMedellin = ratify.Constraint{Type: ratify.ConstraintGeoBBox, MinLat: 6.0, MaxLat: 6.5, MinLon: -76.0, MaxLon: -75.5}
	circleMed    = ratify.Constraint{Type: ratify.ConstraintGeoCircle, Lat: 6.25, Lon: -75.56, RadiusM: 1000}
)

func amountFixture(name, desc, certID string, amount float64) *fixture {
	ctx := ratify.VerifierContext{RequestedAmount: amount, RequestedCurrency: "USD", HasAmount: true}
	return buildContextFixture(name, desc, certID, ratify.ScopeTransactPurchase, amountUSD100, ctx,
		&verifierContextInput{RequestedAmount: f64(amount), RequestedCurrency: "USD"})
}

func speedFixture(name, desc, certID string, speed float64) *fixture {
	ctx := ratify.VerifierContext{CurrentSpeedMps: speed, HasSpeed: true}
	return buildContextFixture(name, desc, certID, ratify.ScopeVehicleOperate, speed10, ctx,
		&verifierContextInput{CurrentSpeedMps: f64(speed)})
}

func locationFixture(name, desc, certID string, c ratify.Constraint, lat, lon float64) *fixture {
	ctx := ratify.VerifierContext{CurrentLat: lat, CurrentLon: lon, HasLocation: true}
	return buildContextFixture(name, desc, certID, ratify.ScopeVehicleOperate, c, ctx,
		&verifierContextInput{CurrentLat: f64(lat), CurrentLon: f64(lon)})
}

func genConstraintMaxAmountNaNDenied() *fixture {
	return amountFixture("constraint_max_amount_nan_denied",
		"max_amount 100 USD; requested amount is NaN. NaN compares false against the cap, "+
			"so a naive check passes it. Must fail constraint_denied.",
		"00000000-0000-0000-0000-000000000072", nanF)
}

func genConstraintMaxAmountNegativeInfinityDenied() *fixture {
	return amountFixture("constraint_max_amount_negative_infinity_denied",
		"max_amount 100 USD; requested amount is -Infinity. Must fail constraint_denied.",
		"00000000-0000-0000-0000-000000000073", negInfF)
}

func genConstraintMaxAmountNegativeDenied() *fixture {
	return amountFixture("constraint_max_amount_negative_denied",
		"max_amount 100 USD; requested amount is -5. A negative amount is below every cap, "+
			"so it must be refused as invalid context: constraint_denied.",
		"00000000-0000-0000-0000-000000000074", -5)
}

func genConstraintMaxSpeedNaNDenied() *fixture {
	return speedFixture("constraint_max_speed_mps_nan_denied",
		"max_speed_mps 10; current speed is NaN. Must fail constraint_denied.",
		"00000000-0000-0000-0000-000000000075", nanF)
}

func genConstraintMaxSpeedInfinityDenied() *fixture {
	return speedFixture("constraint_max_speed_mps_infinity_denied",
		"max_speed_mps 10; current speed is +Infinity. Must fail constraint_denied.",
		"00000000-0000-0000-0000-000000000076", posInfF)
}

func genConstraintMaxSpeedNegativeDenied() *fixture {
	return speedFixture("constraint_max_speed_mps_negative_denied",
		"max_speed_mps 10; current speed is -1. Speed is a magnitude, so a negative value "+
			"is invalid context: constraint_denied.",
		"00000000-0000-0000-0000-000000000077", -1)
}

func genConstraintGeoBBoxNaNDenied() *fixture {
	return locationFixture("constraint_geo_bbox_nan_denied",
		"geo_bbox around Medellin; current lat and lon are NaN (for example a GNSS receiver "+
			"with no fix). Must fail constraint_denied.",
		"00000000-0000-0000-0000-000000000078", bboxMedellin, nanF, nanF)
}

func genConstraintGeoBBoxLonNaNDenied() *fixture {
	return locationFixture("constraint_geo_bbox_lon_nan_denied",
		"geo_bbox around Medellin; latitude is inside the box, longitude is NaN. "+
			"Must fail constraint_denied.",
		"00000000-0000-0000-0000-000000000079", bboxMedellin, 6.25, nanF)
}

func genConstraintGeoBBoxAltitudeNaNDenied() *fixture {
	c := bboxMedellin
	c.MinAltM, c.MaxAltM = 0, 120
	ctx := ratify.VerifierContext{CurrentLat: 6.25, CurrentLon: -75.75, CurrentAltM: nanF, HasLocation: true}
	return buildContextFixture("constraint_geo_bbox_altitude_nan_denied",
		"geo_bbox around Medellin with altitude bounds [0, 120] m; position is inside, "+
			"altitude is NaN. Must fail constraint_denied.",
		"00000000-0000-0000-0000-00000000007a", ratify.ScopeVehicleOperate, c, ctx,
		&verifierContextInput{CurrentLat: f64(6.25), CurrentLon: f64(-75.75), CurrentAltM: f64(nanF)})
}

func genConstraintGeoCircleNaNDenied() *fixture {
	return locationFixture("constraint_geo_circle_nan_denied",
		"geo_circle 1 km around Medellin; current latitude is NaN, so the haversine "+
			"distance is NaN. Must fail constraint_denied.",
		"00000000-0000-0000-0000-00000000007b", circleMed, nanF, -75.56)
}

func genConstraintGeoCircleLatitudeOutOfRangeDenied() *fixture {
	return locationFixture("constraint_geo_circle_latitude_out_of_range_denied",
		"geo_circle 1 km around Medellin; current latitude is 366.25. The haversine formula "+
			"is periodic and would place this at 6.25, inside the circle. Coordinates outside "+
			"[-90, 90] / [-180, 180] are invalid context: constraint_denied.",
		"00000000-0000-0000-0000-00000000007c", circleMed, 366.25, -75.56)
}

func genConstraintGeoPolygonNaNDenied() *fixture {
	poly := ratify.Constraint{Type: ratify.ConstraintGeoPolygon, Points: [][2]float64{
		{6.0, -76.0}, {6.0, -75.5}, {6.5, -75.5}, {6.5, -76.0},
	}}
	return locationFixture("constraint_geo_polygon_nan_denied",
		"geo_polygon around Medellin; current lat and lon are NaN. Must fail constraint_denied.",
		"00000000-0000-0000-0000-00000000007d", poly, nanF, nanF)
}

// ============================================================================
// Malformed time_window HH:MM (SPEC §5.7.2)
// ============================================================================
//
// start and end are exactly two ASCII digits, a colon and two ASCII digits.
// Each row is a spelling that one SDK's number parser used to accept: Python
// int() takes "+9" and full-width digits, Rust i32::parse takes "+9", JS
// Number() takes " 9" and "9.", and Go's byte arithmetic read "1/" as 09.

func timeWindowBadStartFixture(name, desc, certID, start string) *fixture {
	c := ratify.Constraint{Type: ratify.ConstraintTimeWindow, Start: start, End: "17:00", TZ: "UTC"}
	fx := buildContextFixture(name, desc, certID, ratify.ScopeInfrastructureMonitor, c,
		ratify.VerifierContext{}, &verifierContextInput{})
	if want := "bad start time: " + start; !strings.HasSuffix(fx.Expected.VerifyResult.ErrorReason, want) {
		panic(name + ": expected error_reason ending in " + want)
	}
	return fx
}

func genTimeWindowBadStartPlusSign() *fixture {
	return timeWindowBadStartFixture("constraint_time_window_bad_start_plus_sign",
		"time_window start \"+9:00\" is not HH:MM; must fail constraint_denied, never read as 09:00.",
		"00000000-0000-0000-0000-00000000007e", "+9:00")
}

func genTimeWindowBadStartFullWidthDigits() *fixture {
	return timeWindowBadStartFixture("constraint_time_window_bad_start_full_width_digits",
		"time_window start uses full-width digits (U+FF10, U+FF19); only ASCII digits are HH:MM. constraint_denied.",
		"00000000-0000-0000-0000-00000000007f", "\uff10\uff19:00")
}

func genTimeWindowBadStartNonDigitByte() *fixture {
	return timeWindowBadStartFixture("constraint_time_window_bad_start_non_digit_byte",
		"time_window start \"1/:00\": '/' is the byte before '0', so digit arithmetic without a check reads 09:00. constraint_denied.",
		"00000000-0000-0000-0000-000000000080", "1/:00")
}

func genTimeWindowBadStartLeadingSpace() *fixture {
	return timeWindowBadStartFixture("constraint_time_window_bad_start_leading_space",
		"time_window start \" 9:00\" has a leading space instead of a zero. constraint_denied.",
		"00000000-0000-0000-0000-000000000081", " 9:00")
}

func genTimeWindowBadStartTrailingDot() *fixture {
	return timeWindowBadStartFixture("constraint_time_window_bad_start_trailing_dot",
		"time_window start \"9.:00\" is not two digits. constraint_denied.",
		"00000000-0000-0000-0000-000000000082", "9.:00")
}

// constraint_canonical_numbers pins how every SDK writes constraint floats
// into the signed bytes (SPEC §6.1, RFC 8785: ECMAScript Number::toString).
// Each value sits where an SDK used to differ: 1e-5 (Python wrote 1e-05),
// -1e-7 (Rust wrote -0.0000001), -0 (Go wrote -0), 2.5e-7, 1e21 (Python and
// Rust wrote the integer digits), and 1608882928643910.25, which lies exactly
// between two 17-digit strings that both round-trip: RFC 8785 takes the one
// ending in an even digit, ...910.2, where Rust's shortest printer gave .3. Every SDK must
// rebuild byte-identical delegation_sign_bytes and accept the bundle.
func genConstraintCanonicalNumbers() *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	constraints := []ratify.Constraint{
		{Type: ratify.ConstraintGeoCircle, Lat: 0.00001, Lon: -0.0000001, RadiusM: 1608882928643910.25},
		{Type: ratify.ConstraintGeoBBox, MinLat: math.Copysign(0, -1), MaxLat: 0.00001, MinLon: -0.0000001, MaxLon: 0.00000025},
		{Type: ratify.ConstraintMaxAmount, MaxAmount: 1e21, Currency: "USD"},
	}
	cert := buildCertWithConstraints("00000000-0000-0000-0000-000000000083", human, agent,
		[]string{ratify.ScopeTransactPurchase}, constraints, fixtureIssuedAt, fixtureExpiresAt)
	name := "constraint_canonical_numbers"
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, deterministicChallenge(name), fixtureNow)
	ctx := ratify.VerifierContext{CurrentLat: 0, CurrentLon: 0, HasLocation: true,
		RequestedAmount: 1, RequestedCurrency: "USD", HasAmount: true}
	fx := buildConstraintFixture(name,
		"Constraint floats that SDKs used to canonicalize differently (1e-5, -1e-7, -0, 2.5e-7, 1e21, and a value halfway between two shortest digit strings). "+
			"Every SDK must rebuild the same signed bytes (RFC 8785 number form) and accept.",
		[]entity{human, agent}, []ratify.DelegationCert{cert}, &bundle,
		ratify.VerifyOptions{RequiredScope: ratify.ScopeTransactPurchase, Now: unixTime(fixtureNow), Context: ctx},
		&verifierContextInput{CurrentLat: f64(0), CurrentLon: f64(0), RequestedAmount: f64(1), RequestedCurrency: "USD"})
	if !fx.Expected.VerifyResult.Valid {
		panic(name + ": reference verifier must accept: " + fx.Expected.VerifyResult.ErrorReason)
	}
	return fx
}

// ============================================================================
// Boundaries, presence and error text (cross-SDK agreement)
// ============================================================================

// buildExpectFixture builds a one-constraint fixture and checks the reference
// verdict: wantStatus "" means the bundle must be accepted; otherwise the
// identity_status must match and error_reason must end with wantSuffix.
func buildExpectFixture(name, desc, certID, scope string, c ratify.Constraint, ctx ratify.VerifierContext, capture *verifierContextInput, wantStatus, wantSuffix string) *fixture {
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCertWithConstraints(certID, human, agent, []string{scope},
		[]ratify.Constraint{c}, fixtureIssuedAt, fixtureExpiresAt)
	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, deterministicChallenge(name), fixtureNow)
	fx := buildConstraintFixture(name, desc, []entity{human, agent},
		[]ratify.DelegationCert{cert}, &bundle,
		ratify.VerifyOptions{RequiredScope: scope, Now: unixTime(fixtureNow), Context: ctx}, capture)
	got := fx.Expected.VerifyResult
	switch {
	case wantStatus == "" && got.Valid:
	case wantStatus != "" && !got.Valid && got.IdentityStatus == wantStatus && strings.HasSuffix(got.ErrorReason, wantSuffix):
	default:
		panic(fmt.Errorf("%s: reference verifier returned valid=%v %s %q", name, got.Valid, got.IdentityStatus, got.ErrorReason))
	}
	return fx
}

func genConstraintMaxAmountMissingCurrency() *fixture {
	ctx := ratify.VerifierContext{RequestedAmount: 50, HasAmount: true}
	return buildExpectFixture("constraint_max_amount_missing_currency",
		"max_amount 100 USD; the context has an amount but no currency. The currency is absent context: constraint_unverifiable.",
		"00000000-0000-0000-0000-000000000084", ratify.ScopeTransactPurchase, amountUSD100, ctx,
		&verifierContextInput{RequestedAmount: f64(50)},
		ratify.IdentityStatusConstraintUnverifiable, "no requested currency in context")
}

func genConstraintMaxAmountAtCapAccept() *fixture {
	ctx := ratify.VerifierContext{RequestedAmount: 100, RequestedCurrency: "USD", HasAmount: true}
	return buildExpectFixture("constraint_max_amount_at_cap_accept",
		"max_amount 100 USD; requested exactly 100 USD. The cap is inclusive: accepted.",
		"00000000-0000-0000-0000-000000000085", ratify.ScopeTransactPurchase, amountUSD100, ctx,
		&verifierContextInput{RequestedAmount: f64(100), RequestedCurrency: "USD"}, "", "")
}

func genConstraintMaxAmountRoundingTieDenied() *fixture {
	c := ratify.Constraint{Type: ratify.ConstraintMaxAmount, MaxAmount: 1.115, Currency: "USD"}
	ctx := ratify.VerifierContext{RequestedAmount: 1.125, RequestedCurrency: "USD", HasAmount: true}
	return buildExpectFixture("constraint_max_amount_rounding_tie_denied",
		"max_amount 1.115 USD; requested 1.125 USD is over the cap. 1.125 is an exact binary tie at two decimals: "+
			"error_reason rounds it half to even (1.12), as Go, Python and Rust format it.",
		"00000000-0000-0000-0000-000000000086", ratify.ScopeTransactPurchase, c, ctx,
		&verifierContextInput{RequestedAmount: f64(1.125), RequestedCurrency: "USD"},
		ratify.IdentityStatusConstraintDenied, "amount 1.12 USD exceeds max 1.11 USD")
}

func genConstraintMaxSpeedAtCapAccept() *fixture {
	ctx := ratify.VerifierContext{CurrentSpeedMps: 10, HasSpeed: true}
	return buildExpectFixture("constraint_max_speed_mps_at_cap_accept",
		"max_speed_mps 10; current speed exactly 10. The cap is inclusive: accepted.",
		"00000000-0000-0000-0000-000000000087", ratify.ScopeVehicleOperate, speed10, ctx,
		&verifierContextInput{CurrentSpeedMps: f64(10)}, "", "")
}

func genConstraintMaxSpeedNegativeZeroAccept() *fixture {
	negZero := math.Copysign(0, -1)
	ctx := ratify.VerifierContext{CurrentSpeedMps: negZero, HasSpeed: true}
	return buildExpectFixture("constraint_max_speed_mps_negative_zero_accept",
		"max_speed_mps 10; current speed is -0, which is zero, not negative: accepted.",
		"00000000-0000-0000-0000-000000000088", ratify.ScopeVehicleOperate, speed10, ctx,
		&verifierContextInput{CurrentSpeedMps: f64(negZero)}, "", "")
}

func genConstraintMaxSpeedHugeDenied() *fixture {
	ctx := ratify.VerifierContext{CurrentSpeedMps: 2.5e21, HasSpeed: true}
	return buildExpectFixture("constraint_max_speed_mps_huge_denied",
		"max_speed_mps 10; current speed 2.5e21. Denied, and error_reason writes the speed in fixed notation in every SDK.",
		"00000000-0000-0000-0000-000000000089", ratify.ScopeVehicleOperate, speed10, ctx,
		&verifierContextInput{CurrentSpeedMps: f64(2.5e21)},
		ratify.IdentityStatusConstraintDenied, "speed 2500000000000000000000.00mps exceeds max 10.00mps")
}

func genConstraintGeoBBoxNegativeAltitudeAccept() *fixture {
	c := bboxMedellin
	c.MinAltM, c.MaxAltM = -50, 120
	ctx := ratify.VerifierContext{CurrentLat: 6.25, CurrentLon: -75.75, CurrentAltM: -10, HasLocation: true}
	return buildExpectFixture("constraint_geo_bbox_negative_altitude_accept",
		"geo_bbox with altitude bounds [-50, 120] m; altitude -10 m (below sea level) is a valid value inside the bounds: accepted.",
		"00000000-0000-0000-0000-00000000008a", ratify.ScopeVehicleOperate, c, ctx,
		&verifierContextInput{CurrentLat: f64(6.25), CurrentLon: f64(-75.75), CurrentAltM: f64(-10)}, "", "")
}

func genConstraintGeoCircleLongitudeOutOfRangeDenied() *fixture {
	ctx := ratify.VerifierContext{CurrentLat: 6.25, CurrentLon: 284.44, HasLocation: true}
	return buildExpectFixture("constraint_geo_circle_longitude_out_of_range_denied",
		"geo_circle 1 km around Medellin; longitude 284.44 is -75.56 plus 360, which the periodic haversine formula "+
			"would place inside. Out of [-180, 180]: constraint_denied.",
		"00000000-0000-0000-0000-00000000008b", ratify.ScopeVehicleOperate, circleMed, ctx,
		&verifierContextInput{CurrentLat: f64(6.25), CurrentLon: f64(284.44)},
		ratify.IdentityStatusConstraintDenied, "invalid current location: latitude must be within [-90, 90] and longitude within [-180, 180]")
}

func timeWindowFixture(name, desc, certID, start, end, tz, wantSuffix string) *fixture {
	c := ratify.Constraint{Type: ratify.ConstraintTimeWindow, Start: start, End: end, TZ: tz}
	return buildExpectFixture(name, desc, certID, ratify.ScopeInfrastructureMonitor, c,
		ratify.VerifierContext{}, &verifierContextInput{}, ratify.IdentityStatusConstraintDenied, wantSuffix)
}

func genTimeWindowBadEndHour24() *fixture {
	return timeWindowFixture("constraint_time_window_bad_end_hour_24",
		"time_window end \"24:00\": hours run 00-23. constraint_denied.",
		"00000000-0000-0000-0000-00000000008c", "09:00", "24:00", "UTC", "bad end time: 24:00")
}

func genTimeWindowBadEndMinute60() *fixture {
	return timeWindowFixture("constraint_time_window_bad_end_minute_60",
		"time_window end \"09:60\": minutes run 00-59. constraint_denied.",
		"00000000-0000-0000-0000-00000000008d", "09:00", "09:60", "UTC", "bad end time: 09:60")
}

func genTimeWindowBadEndTrailingSpace() *fixture {
	return timeWindowFixture("constraint_time_window_bad_end_trailing_space",
		"time_window end \"17:00 \" has a trailing space. constraint_denied.",
		"00000000-0000-0000-0000-00000000008e", "09:00", "17:00 ", "UTC", "bad end time: 17:00 ")
}

func genTimeWindowBadStartAndUnknownZone() *fixture {
	return timeWindowFixture("constraint_time_window_bad_start_and_unknown_zone",
		"time_window with a bad start and a zone that is not an IANA name. Every SDK checks start, end, then zone, "+
			"so the start is reported.",
		"00000000-0000-0000-0000-00000000008f", "+9:00", "17:00", "Mars/Olympus", "bad start time: +9:00")
}

func genConstraintGeoCircleSeventeenDigitsAccept() *fixture {
	// 17 significant digits: a JSON parser that is not correctly rounded
	// reads this one binary step off and rebuilds different signed bytes.
	c := ratify.Constraint{Type: ratify.ConstraintGeoCircle, Lat: -19.971749711342042, Lon: 12.336305790755759, RadiusM: 1000}
	ctx := ratify.VerifierContext{CurrentLat: -19.971749711342042, CurrentLon: 12.336305790755759, HasLocation: true}
	return buildExpectFixture("constraint_geo_circle_seventeen_digits_accept",
		"geo_circle whose center has 17 significant digits; the agent is at the center. Every SDK must parse the "+
			"numbers exactly to rebuild the signed bytes: accepted.",
		"00000000-0000-0000-0000-000000000090", ratify.ScopeVehicleOperate, c, ctx,
		&verifierContextInput{CurrentLat: f64(-19.971749711342042), CurrentLon: f64(12.336305790755759)}, "", "")
}

func genConstraintMaxAmountBeyondSafeIntegerRejected() *fixture {
	const name = "constraint_max_amount_beyond_safe_integer_rejected"
	human := newEntity("human_root", 0x01)
	agent := newEntity("agent", 0x02)
	cert := buildCertWithConstraints("00000000-0000-0000-0000-000000000091", human, agent,
		[]string{ratify.ScopeTransactPurchase},
		[]ratify.Constraint{{Type: ratify.ConstraintMaxAmount, MaxAmount: 1e15, Currency: "USD"}},
		fixtureIssuedAt, fixtureExpiresAt)
	// Sign the bytes an encoder without the safe-integer rule wrote for a
	// bound of 1e16: the integer token 10000000000000000. SPEC §6.2 forbids
	// that token, so every verifier must refuse to rebuild these bytes.
	data, err := ratify.DelegationSignBytes(&cert)
	if err != nil {
		panic(err)
	}
	const okBound, badBound = `"max_amount":1000000000000000,`, `"max_amount":10000000000000000,`
	if strings.Count(string(data), okBound) != 1 {
		panic(name + ": bound not found in sign bytes")
	}
	signCertOverBytes(&cert, []byte(strings.Replace(string(data), okBound, badBound, 1)), human.priv)
	cert.Constraints[0].MaxAmount = 1e16

	bundle := buildBundle(agent, []ratify.DelegationCert{cert}, deterministicChallenge(name), fixtureNow)
	opts := ratify.VerifyOptions{
		RequiredScope: ratify.ScopeTransactPurchase,
		Now:           unixTime(fixtureNow),
		Context:       ratify.VerifierContext{RequestedAmount: 50, RequestedCurrency: "USD", HasAmount: true},
	}
	result := ratify.Verify(&bundle, opts)
	const wantReason = "bad_signature: cert 0: serializing delegation for verification: canonical JSON: " +
		"integer 10000000000000000 outside the safe-integer range [-(2^53-1), 2^53-1]"
	if result.Valid || string(result.IdentityStatus) != "invalid" || result.ErrorReason != wantReason {
		panic(fmt.Errorf("%s: reference verifier returned valid=%v %s %q", name, result.Valid, result.IdentityStatus, result.ErrorReason))
	}
	challengeBytes := ratify.ChallengeSignBytesWithStream(bundle.Challenge, bundle.ChallengeAt, bundle.SessionContext, bundle.StreamID, bundle.StreamSeq)
	return &fixture{
		Name: name,
		Description: "max_amount 1e16 USD, spelled 1e+16 on the wire, signed over the bytes an encoder without the " +
			"safe-integer rule wrote (the integer 10000000000000000). Canonical JSON may not contain an integer " +
			"beyond 2^53-1 (SPEC §6.2), so every SDK refuses to build these signed bytes: bad_signature. The " +
			"expected delegation_sign_bytes_hex entry is empty because building the bytes must fail.",
		ProtocolVersion: ratify.ProtocolVersion,
		Kind:            "verify",
		Entities:        []entity{human, agent},
		Timestamps: map[string]int64{
			"verifier_now": fixtureNow,
			"challenge_at": bundle.ChallengeAt,
		},
		ChallengeHex:    hex.EncodeToString(bundle.Challenge),
		CertChain:       []ratify.DelegationCert{cert},
		Bundle:          &bundle,
		VerifierContext: &verifierContextInput{RequestedAmount: f64(50), RequestedCurrency: "USD"},
		Expected: expectedBlock{
			DelegationSignBytesHex: []string{""},
			ChallengeSignBytesHex:  hex.EncodeToString(challengeBytes),
			VerifyOptions:          &verifyOptionsInput{RequiredScope: ratify.ScopeTransactPurchase, Now: fixtureNow},
			VerifyResult:           &result,
		},
		// encoding/json writes 1e16 as 10000000000000000, which strict wire
		// decoders reject as an out-of-range integer. Spell it 1e+16, the
		// form a float-writing JSON encoder produces, so the cert decodes
		// and the refusal happens when the signed bytes are rebuilt.
		wireRewrites: []wireRewrite{{`"max_amount": 10000000000000000,`, `"max_amount": 1e+16,`, 2}},
	}
}
