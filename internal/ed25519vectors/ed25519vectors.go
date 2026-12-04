// Package ed25519vectors builds the shared Ed25519 acceptance cases of
// SPEC.md §8.2.1 and SPEC-v2 §2.2 for the v1 and v2 vector generators.
//
// Every case is built from the curve arithmetic with fixed seeds and
// deterministic nonces. Each verdict it records is computed here from the
// specification's rules (Verdicts), never read back from a verifier, and
// Build fails if a construction does not produce the verdicts its case
// claims. Every private seed is public test data and must never be used as
// a production key.
package ed25519vectors

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	"filippo.io/edwards25519"

	ratify "github.com/identities-ai/ratify-protocol/v2"
)

// Key is one honest hybrid key pair with its Ed25519 secret scalar.
type Key struct {
	Pub    ratify.HybridPublicKey
	Priv   ratify.HybridPrivateKey
	secret *edwards25519.Scalar
	prefix []byte
}

// Keys returns the two honest keys the cases use. Every case's ML-DSA-65
// component is signed by Keys()[c.MLDSAKey].
func Keys() [2]*Key {
	return [2]*Key{newKey(0xa1, 0xb1), newKey(0xa2, 0xb2)}
}

func newKey(edByte, mlByte byte) *Key {
	var edSeed, mlSeed [32]byte
	for i := range edSeed {
		edSeed[i], mlSeed[i] = edByte, mlByte
	}
	pub, priv, err := ratify.HybridKeypairFromSeeds(edSeed, mlSeed)
	if err != nil {
		panic(err)
	}
	h := sha512.Sum512(edSeed[:])
	return &Key{Pub: pub, Priv: priv, secret: must(edwards25519.NewScalar().SetBytesWithClamping(h[:32])), prefix: h[32:]}
}

// Case is one Ed25519 component, the message it covers, and its verdicts.
type Case struct {
	Name        string
	Class       string
	Description string
	Message     []byte
	PublicKey   []byte // the 32-byte Ed25519 encoding A_enc
	Signature   []byte // the 64-byte R_enc || S_enc
	// MLDSAKey selects which of Keys() signs the ML-DSA-65 component, and
	// CorruptMLDSA asks the profile generator to break that component.
	MLDSAKey     int
	CorruptMLDSA bool
	// Valid is the hybrid decision: the acceptance algorithm accepts the
	// Ed25519 component and the ML-DSA-65 component is valid.
	Valid bool
	// RFC8032Cofactorless and ZIP215 are informative (see Verdicts).
	RFC8032Cofactorless bool
	ZIP215              bool
}

// Verdicts applies the rules to one Ed25519 component:
//
//   - strict is the acceptance algorithm of SPEC.md §8.2.1 and SPEC-v2 §2.2:
//     canonical A and R, S < L, A and R non-identity points of the
//     prime-order subgroup, and [S]B = R + [k]A.
//   - rfc8032 is RFC 8032 canonical decoding (§5.1.3), S < L, and the
//     cofactorless equation, without the subgroup and identity checks.
//   - zip215 is ZIP-215: decoding that reduces y modulo p and ignores the
//     parity bit of a zero x, S < L, and [8][S]B = [8]R + [8][k]A.
//
// k = SHA-512(R_enc || A_enc || message) mod L over the encodings as given.
func Verdicts(a, sig, message []byte) (strict, rfc8032, zip215 bool) {
	if len(a) != 32 || len(sig) != 64 {
		return false, false, false
	}
	s, err := edwards25519.NewScalar().SetCanonicalBytes(sig[32:])
	if err != nil {
		return false, false, false
	}
	// filippo.io/edwards25519 decodes every non-canonical encoding of a
	// point, which is the ZIP-215 decoding.
	pa, errA := new(edwards25519.Point).SetBytes(a)
	pr, errR := new(edwards25519.Point).SetBytes(sig[:32])
	if errA != nil || errR != nil {
		return false, false, false
	}
	k := challenge(sig[:32], a, message)
	diff := new(edwards25519.Point).ScalarBaseMult(s)
	diff.Subtract(diff, pr)
	diff.Subtract(diff, new(edwards25519.Point).ScalarMult(k, pa))
	identity := edwards25519.NewIdentityPoint()
	cofactorless := diff.Equal(identity) == 1
	cofactored := new(edwards25519.Point).MultByCofactor(diff).Equal(identity) == 1
	canonical := bytes.Equal(pa.Bytes(), a) && bytes.Equal(pr.Bytes(), sig[:32])
	rfc8032 = canonical && cofactorless
	zip215 = cofactored
	strict = rfc8032 && primeOrderNonIdentity(pa) && primeOrderNonIdentity(pr)
	return strict, rfc8032, zip215
}

// lMinusOne is L - 1, little-endian.
var lMinusOne = must(edwards25519.NewScalar().SetCanonicalBytes(mustHex("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")))

// primeOrderNonIdentity reports [L]P = O and P != O, computed as
// [L-1]P = -P.
func primeOrderNonIdentity(p *edwards25519.Point) bool {
	identity := edwards25519.NewIdentityPoint()
	lp := new(edwards25519.Point).ScalarMult(lMinusOne, p)
	return lp.Equal(new(edwards25519.Point).Negate(p)) == 1 && p.Equal(identity) != 1
}

func challenge(r, a, message []byte) *edwards25519.Scalar {
	h := sha512.New()
	h.Write(r)
	h.Write(a)
	h.Write(message)
	return must(edwards25519.NewScalar().SetUniformBytes(h.Sum(nil)))
}

// Encodings used by the cases.
var (
	// identityEnc is the canonical encoding of the identity (x = 0, y = 1).
	identityEnc = append([]byte{0x01}, make([]byte, 31)...)
	// identityYPlusP encodes the identity with y = p + 1.
	identityYPlusP = append(append([]byte{0xee}, bytes.Repeat([]byte{0xff}, 30)...), 0x7f)
	// identityNegativeZero encodes the identity with the parity bit set.
	identityNegativeZero = append(append([]byte{0x01}, make([]byte, 30)...), 0x80)
	// offCurve encodes y = 2, for which no x exists.
	offCurve = append([]byte{0x02}, make([]byte, 31)...)
	// orderL is L, little-endian.
	orderL = mustHex("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
)

// torsion returns the eight points of order dividing 8 as [j]T8, j = 0..7,
// for a point T8 of order exactly 8.
func torsion() [8]*edwards25519.Point {
	t8 := must(new(edwards25519.Point).SetBytes(mustHex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a")))
	identity := edwards25519.NewIdentityPoint()
	var out [8]*edwards25519.Point
	out[0] = identity
	for j := 1; j < 8; j++ {
		out[j] = new(edwards25519.Point).Add(out[j-1], t8)
		if out[j].Equal(identity) == 1 {
			panic("T8 has order below 8")
		}
	}
	if new(edwards25519.Point).Add(out[7], t8).Equal(identity) != 1 {
		panic("T8 does not have order 8")
	}
	return out
}

// nonce is a deterministic nonce scalar for a grinding label and counter.
func nonce(label string, i int) *edwards25519.Scalar {
	h := sha512.Sum512([]byte(fmt.Sprintf("ratify-ed25519-acceptance-nonce/%s/%d", label, i)))
	return must(edwards25519.NewScalar().SetUniformBytes(h[:]))
}

func sig(r []byte, s *edwards25519.Scalar) []byte {
	return append(append([]byte{}, r...), s.Bytes()...)
}

func sigBytes(r, s []byte) []byte {
	return append(append([]byte{}, r...), s...)
}

// addLE adds two 32-byte little-endian integers; the sum must fit.
func addLE(a, b []byte) []byte {
	out := make([]byte, 32)
	var carry uint16
	for i := 0; i < 32; i++ {
		sum := uint16(a[i]) + uint16(b[i]) + carry
		out[i] = byte(sum)
		carry = sum >> 8
	}
	if carry != 0 {
		panic("addLE overflow")
	}
	return out
}

// Build returns every case. message maps a case name to the bytes its
// profile signs (the v1 challenge bytes or the v2 transcript M).
func Build(message func(name string) []byte) []Case {
	keys := Keys()
	k1, k2 := keys[0], keys[1]
	a1 := k1.Pub.Ed25519
	t := torsion()
	zero := edwards25519.NewScalar()
	var cases []Case

	// addPair records a case after checking its claimed verdicts.
	addPair := func(name, class, description string, build func(m []byte) (pub, signature []byte), valid, rfc, zip bool) *Case {
		m := message(name)
		pub, signature := build(m)
		c := Case{Name: name, Class: class, Description: description, Message: m, PublicKey: pub, Signature: signature, Valid: valid, RFC8032Cofactorless: rfc, ZIP215: zip}
		strict, gotRFC, gotZIP := Verdicts(c.PublicKey, c.Signature, m)
		if strict != valid || gotRFC != rfc || gotZIP != zip {
			panic(fmt.Sprintf("%s: verdicts strict=%v rfc8032=%v zip215=%v, case claims %v %v %v", name, strict, gotRFC, gotZIP, valid, rfc, zip))
		}
		cases = append(cases, c)
		return &cases[len(cases)-1]
	}
	add := func(name, class, description string, pub []byte, signature func(m []byte) []byte, valid, rfc, zip bool) *Case {
		return addPair(name, class, description, func(m []byte) ([]byte, []byte) { return pub, signature(m) }, valid, rfc, zip)
	}
	honest := func(k *Key) func(m []byte) []byte {
		return func(m []byte) []byte { return ed25519.Sign(k.Priv.Ed25519, m) }
	}
	// rfcNonce is the RFC 8032 nonce scalar of k for m.
	rfcNonce := func(k *Key, m []byte) *edwards25519.Scalar {
		h := sha512.New()
		h.Write(k.prefix)
		h.Write(m)
		return must(edwards25519.NewScalar().SetUniformBytes(h.Sum(nil)))
	}
	// withR signs m under k with nonce point encoding rEnc, nonce scalar r
	// and S = r + k*a, where k is hashed over rEnc as given.
	withR := func(k *Key, rEnc []byte, r *edwards25519.Scalar, m []byte) []byte {
		return sig(rEnc, edwards25519.NewScalar().MultiplyAdd(challenge(rEnc, k.Pub.Ed25519, m), k.secret, r))
	}

	// Positives.
	add("honest_key_1", "positive", "RFC 8032 signature by an honest key", a1, honest(k1), true, true, true)
	c := add("honest_key_2", "positive", "RFC 8032 signature by a second honest key", k2.Pub.Ed25519, honest(k2), true, true, true)
	c.MLDSAKey = 1

	// Encodings.
	add("noncanonical_a_identity_y_plus_p", "noncanonical_a",
		"A encodes the identity with y = p + 1 (y >= p); R is the identity and S = 0, so the equation holds once A is decoded leniently",
		identityYPlusP, func([]byte) []byte { return sigBytes(identityEnc, zero.Bytes()) }, false, false, true)
	add("noncanonical_a_identity_negative_zero", "noncanonical_a",
		"A encodes the identity with the parity bit set although x = 0; R is the identity and S = 0",
		identityNegativeZero, func([]byte) []byte { return sigBytes(identityEnc, zero.Bytes()) }, false, false, true)
	add("noncanonical_r_identity_y_plus_p", "noncanonical_r",
		"R encodes the identity with y = p + 1 and S = k*a with k hashed over that encoding: a ZIP-215 decoder accepts it",
		a1, func(m []byte) []byte { return withR(k1, identityYPlusP, zero, m) }, false, false, true)
	add("noncanonical_r_identity_negative_zero", "noncanonical_r",
		"R encodes the identity with the parity bit set and S = k*a with k hashed over that encoding",
		a1, func(m []byte) []byte { return withR(k1, identityNegativeZero, zero, m) }, false, false, true)
	add("off_curve_a", "off_curve_a", "A encodes y = 2, for which no curve point exists; the signature is key 1's",
		offCurve, honest(k1), false, false, false)
	add("off_curve_r", "off_curve_r", "R encodes y = 2, for which no curve point exists; S is key 1's",
		a1, func(m []byte) []byte { return sigBytes(offCurve, ed25519.Sign(k1.Priv.Ed25519, m)[32:]) }, false, false, false)

	// Scalars.
	add("s_equals_l", "noncanonical_s", "S = L with key 1's R", a1,
		func(m []byte) []byte { return sigBytes(ed25519.Sign(k1.Priv.Ed25519, m)[:32], orderL) }, false, false, false)
	add("s_plus_l", "noncanonical_s", "S + L, which is congruent to key 1's valid S modulo L", a1,
		func(m []byte) []byte {
			s := ed25519.Sign(k1.Priv.Ed25519, m)
			return sigBytes(s[:32], addLE(s[32:], orderL))
		}, false, false, false)
	add("s_high_bit", "noncanonical_s", "key 1's valid S with bit 255 set", a1,
		func(m []byte) []byte {
			s := ed25519.Sign(k1.Priv.Ed25519, m)
			s[63] |= 0x80
			return s
		}, false, false, false)

	// Identity.
	add("identity_a_identity_r", "identity_a",
		"A and R are the identity and S = 0: the cofactorless equation holds for every message",
		identityEnc, func([]byte) []byte { return sigBytes(identityEnc, zero.Bytes()) }, false, true, true)
	add("identity_a", "identity_a",
		"A is the identity, R = [r]B and S = r: the cofactorless equation holds for every message",
		identityEnc, func([]byte) []byte {
			r := nonce("identity_a", 0)
			return sig(new(edwards25519.Point).ScalarBaseMult(r).Bytes(), r)
		}, false, true, true)
	add("identity_r", "identity_r",
		"R is the identity and S = k*a under key 1: the output of RFC 8032 signing when the nonce scalar is 0 mod L, which a signer must refuse to emit",
		a1, func(m []byte) []byte { return withR(k1, identityEnc, zero, m) }, false, true, true)

	// Small order. With A = T of small order and S = r, R = [r]B, the
	// equation holds exactly when [k]T is the identity.
	smallA := func(label string, wantIdentity bool) func(m []byte) []byte {
		return func(m []byte) []byte {
			for i := 0; i < 1000; i++ {
				r := nonce(label, i)
				rEnc := new(edwards25519.Point).ScalarBaseMult(r).Bytes()
				kt := new(edwards25519.Point).ScalarMult(challenge(rEnc, t[1].Bytes(), m), t[1])
				if (kt.Equal(edwards25519.NewIdentityPoint()) == 1) == wantIdentity {
					return sig(rEnc, r)
				}
			}
			panic("no nonce found for " + label)
		}
	}
	add("small_order_a_cofactorless_valid", "small_order_a",
		"A is a point of order 8; the nonce is ground until [k]A is the identity, so [S]B = R + [k]A holds with S = r",
		t[1].Bytes(), smallA("small_order_a_cofactorless_valid", true), false, true, true)
	add("small_order_a_cofactored_only", "small_order_a",
		"A is a point of order 8 and [k]A is not the identity, so only the cofactored equation holds",
		t[1].Bytes(), smallA("small_order_a_cofactored_only", false), false, false, true)
	for _, o := range []struct {
		name string
		p    *edwards25519.Point
	}{{"8", t[1]}, {"4", t[2]}, {"2", t[4]}} {
		p := o.p
		add("small_order_r_order_"+o.name, "small_order_r",
			"R is a point of order "+o.name+" and S = k*a under key 1, so only the cofactored equation holds",
			a1, func(m []byte) []byte { return withR(k1, p.Bytes(), zero, m) }, false, false, true)
	}
	// A and R both of small order with S = 0: the equation holds when
	// R = -[k]A. Search the non-identity torsion points for such a pair,
	// preferring A of order 8.
	addPair("small_order_a_and_r_cofactorless_valid", "small_order_a",
		"A and R are non-identity points of small order with R = -[k]A and S = 0, so the cofactorless equation holds",
		func(m []byte) ([]byte, []byte) {
			for _, i := range []int{1, 3, 5, 7, 2, 6, 4} {
				for j := 1; j < 8; j++ {
					aEnc, rEnc := t[i].Bytes(), t[j].Bytes()
					kA := new(edwards25519.Point).ScalarMult(challenge(rEnc, aEnc, m), t[i])
					if new(edwards25519.Point).Add(t[j], kA).Equal(edwards25519.NewIdentityPoint()) == 1 {
						return aEnc, sigBytes(rEnc, zero.Bytes())
					}
				}
			}
			panic("no small-order pair satisfies the equation")
		}, false, true, true)

	// Mixed order: A' = [a]B + T8 under key 1's secret.
	mixedA := new(edwards25519.Point).Add(new(edwards25519.Point).ScalarBaseMult(k1.secret), t[1]).Bytes()
	mixedASig := func(label string, wantIdentity bool) func(m []byte) []byte {
		return func(m []byte) []byte {
			for i := 0; i < 1000; i++ {
				r := nonce(label, i)
				rEnc := new(edwards25519.Point).ScalarBaseMult(r).Bytes()
				k := challenge(rEnc, mixedA, m)
				kt := new(edwards25519.Point).ScalarMult(k, t[1])
				if (kt.Equal(edwards25519.NewIdentityPoint()) == 1) == wantIdentity {
					return sig(rEnc, edwards25519.NewScalar().MultiplyAdd(k, k1.secret, r))
				}
			}
			panic("no nonce found for " + label)
		}
	}
	add("mixed_order_a_cofactorless_valid", "mixed_order_a",
		"A = [a]B + T for a point T of order 8; the nonce is ground until [k]T is the identity, so [S]B = R + [k]A holds",
		mixedA, mixedASig("mixed_order_a_cofactorless_valid", true), false, true, true)
	add("mixed_order_a_cofactored_only", "mixed_order_a",
		"A = [a]B + T for a point T of order 8 and [k]T is not the identity, so only the cofactored equation holds",
		mixedA, mixedASig("mixed_order_a_cofactored_only", false), false, false, true)
	add("mixed_order_r", "mixed_order_r",
		"R = [r]B + T for key 1's RFC 8032 nonce r and a point T of order 8, with S = r + k*a: only the cofactored equation holds",
		a1, func(m []byte) []byte {
			r := rfcNonce(k1, m)
			rEnc := new(edwards25519.Point).Add(new(edwards25519.Point).ScalarBaseMult(r), t[1]).Bytes()
			return withR(k1, rEnc, r, m)
		}, false, false, true)
	add("mixed_order_a_and_r_cofactorless_valid", "mixed_order_r",
		"A = [a]B + T and R = [r]B + T' with T' = -[k]T a non-identity point of small order, so the cofactorless equation holds",
		mixedA, func(m []byte) []byte {
			for i := 0; i < 1000; i++ {
				r := nonce("mixed_order_a_and_r", i)
				rb := new(edwards25519.Point).ScalarBaseMult(r)
				for j := 1; j < 8; j++ {
					rEnc := new(edwards25519.Point).Add(rb, t[j]).Bytes()
					k := challenge(rEnc, mixedA, m)
					kt := new(edwards25519.Point).ScalarMult(k, t[1])
					if new(edwards25519.Point).Add(t[j], kt).Equal(edwards25519.NewIdentityPoint()) == 1 {
						return sig(rEnc, edwards25519.NewScalar().MultiplyAdd(k, k1.secret, r))
					}
				}
			}
			panic("no nonce found for mixed-order A and R")
		}, false, true, true)

	// @noble/ed25519 before 3.0.1 hashed an empty challenge input for a
	// non-canonical R, so S = SHA-512("")*a verified for every message.
	emptyChallenge := sha512.Sum512(nil)
	k0 := must(edwards25519.NewScalar().SetUniformBytes(emptyChallenge[:]))
	universal := func([]byte) []byte { return sig(identityYPlusP, edwards25519.NewScalar().Multiply(k0, k1.secret)) }
	add("universal_noncanonical_r_message_1", "noncanonical_r",
		"R encodes the identity with y = p + 1 and S = k0*a with k0 = SHA-512 of the empty string: a decoder that hashed an empty challenge for a non-canonical R accepted it for every message",
		a1, universal, false, false, false)
	add("universal_noncanonical_r_message_2", "noncanonical_r",
		"the same Ed25519 component as universal_noncanonical_r_message_1 over another message",
		a1, universal, false, false, false)

	// Hybrid: a valid Ed25519 component never replaces ML-DSA-65.
	c = add("ml_dsa_65_invalid", "ml_dsa_65_invalid",
		"key 1's valid Ed25519 component beside an ML-DSA-65 component with one bit flipped",
		a1, honest(k1), true, true, true)
	c.CorruptMLDSA, c.Valid = true, false
	return cases
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func mustHex(s string) []byte { return must(hex.DecodeString(s)) }

// BE64 appends the big-endian encoding of v.
func BE64(b []byte, v int64) []byte { return binary.BigEndian.AppendUint64(b, uint64(v)) }

// IdentityEncoding returns the canonical encoding of the identity point.
func IdentityEncoding() []byte { return bytes.Clone(identityEnc) }

// IdentityNonceSignature returns the Ed25519 component an RFC 8032 signer
// with this seed would produce over message if its nonce scalar were 0 mod
// L: R is the identity and S = k*a. It satisfies the cofactorless equation,
// and the acceptance algorithm rejects it.
func IdentityNonceSignature(seed [32]byte, message []byte) []byte {
	h := sha512.Sum512(seed[:])
	a := must(edwards25519.NewScalar().SetBytesWithClamping(h[:32]))
	pub := new(edwards25519.Point).ScalarBaseMult(a).Bytes()
	return sig(identityEnc, edwards25519.NewScalar().Multiply(challenge(identityEnc, pub, message), a))
}
