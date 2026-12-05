package stricted25519

import (
	"bytes"
	"crypto/ed25519"
	"filippo.io/edwards25519"
)

// v2Ed25519Order is the Ed25519 subgroup order L, encoded little-endian.
var v2Ed25519Order = [32]byte{
	0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
	0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
}

func ValidScalar(s []byte) bool {
	if len(s) != len(v2Ed25519Order) {
		return false
	}
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] != v2Ed25519Order[i] {
			return s[i] < v2Ed25519Order[i]
		}
	}
	return false
}

func ValidPoint(encoded []byte) bool {
	if len(encoded) != ed25519.PublicKeySize {
		return false
	}
	point, err := new(edwards25519.Point).SetBytes(encoded)
	if err != nil || !bytes.Equal(point.Bytes(), encoded) {
		return false
	}

	return v2Ed25519PrimeOrder(point)
}

// v2Ed25519PrimeOrder checks [L]P = identity and rejects the identity. This
// excludes both small-order and mixed-order points; cofactor multiplication
// alone would not reject mixed-order points.
func v2Ed25519PrimeOrder(point *edwards25519.Point) bool {
	multiple := edwards25519.NewIdentityPoint()
	for bit := 252; bit >= 0; bit-- {
		multiple.Add(multiple, multiple)
		if (v2Ed25519Order[bit/8]>>(bit%8))&1 == 1 {
			multiple.Add(multiple, point)
		}
	}
	return multiple.Equal(edwards25519.NewIdentityPoint()) == 1 &&
		point.Equal(edwards25519.NewIdentityPoint()) != 1
}

// Verify applies the Protocol Ed25519 acceptance algorithm.
func Verify(pub, msg, sig []byte) bool {
	return len(pub) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize &&
		ValidPoint(pub) && ValidPoint(sig[:ed25519.PublicKeySize]) &&
		ValidScalar(sig[ed25519.PublicKeySize:]) && ed25519.Verify(pub, msg, sig)
}
