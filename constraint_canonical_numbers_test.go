package ratify

import (
	"math"
	"strings"
	"testing"
)

// Negative zero must be written as 0 (RFC 8785, SPEC §6.1) in every float a
// constraint carries, including polygon points and altitude bounds; the other
// SDKs write 0, so "-0" in Go's signed bytes broke cross-SDK verification.
func TestConstraintNegativeZeroIsWrittenAsZero(t *testing.T) {
	nz := math.Copysign(0, -1)
	cs := []Constraint{
		{Type: ConstraintGeoCircle, Lat: nz, Lon: nz, RadiusM: 10},
		{Type: ConstraintGeoPolygon, Points: [][2]float64{{nz, nz}, {1, nz}, {1, 1}}},
		{Type: ConstraintGeoBBox, MinLat: nz, MaxLat: 1, MinLon: nz, MaxLon: 1, MinAltM: nz, MaxAltM: 5},
		{Type: ConstraintMaxSpeedMps, MaxMps: nz},
		{Type: ConstraintMaxAmount, MaxAmount: nz, Currency: "USD"},
	}
	for _, c := range cs {
		b, err := CanonicalJSON(c)
		if err != nil {
			t.Fatalf("%s: %v", c.Type, err)
		}
		if strings.Contains(string(b), "-0") {
			t.Errorf("%s: canonical bytes contain -0: %s", c.Type, b)
		}
	}
}

// The verifier-context hash writes negative zero as 0 too, so Go and the
// other SDKs hash the same bytes.
func TestVerifierContextHashNegativeZero(t *testing.T) {
	nz := math.Copysign(0, -1)
	a, err := VerifierContextHash(VerifierContext{CurrentLat: nz, CurrentLon: nz, CurrentAltM: nz, HasLocation: true,
		CurrentSpeedMps: nz, HasSpeed: true, RequestedAmount: nz, RequestedCurrency: "USD", HasAmount: true})
	if err != nil {
		t.Fatal(err)
	}
	b, err := VerifierContextHash(VerifierContext{HasLocation: true, HasSpeed: true, RequestedCurrency: "USD", HasAmount: true})
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Fatal("hash of -0 context differs from hash of 0 context")
	}
}
