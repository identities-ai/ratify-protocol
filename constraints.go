package ratify

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/identities-ai/ratify-protocol/v2/internal/tzdbv2"
)

// ConstraintEvaluator is a pluggable evaluator for extension constraint
// types (SPEC §17.7). Built-in types (geo_circle, geo_polygon, geo_bbox,
// time_window, max_speed_mps, max_amount, max_rate — §5.7.2) are evaluated
// by the SDK directly; an evaluator is consulted ONLY for types the SDK
// does not natively understand. An evaluator returning `nil` allows the
// constraint; any other error rejects. To explicitly mark a constraint as
// requiring context the caller hasn't supplied, return a wrapped
// `ErrConstraintUnverifiable`. Registering a built-in type name (e.g.
// "geo_circle") is a no-op — the SDK's hard-coded evaluator wins.
type ConstraintEvaluator interface {
	Evaluate(c Constraint, certID string, ctx VerifierContext, now time.Time) error
}

// ErrConstraintUnverifiable, when wrapped or returned from a
// ConstraintEvaluator, routes the failure to identity_status
// `constraint_unverifiable` rather than `constraint_denied`. Use this for
// "I don't have the inputs to decide" — never for "the cert says no."
var ErrConstraintUnverifiable = errors.New("constraint_unverifiable")

// evaluateConstraints runs every Constraint on cert against the caller-supplied
// VerifierContext. Returns nil iff all pass; a descriptive error otherwise.
// Fail-closed: an unknown Type or a constraint whose required context field
// is absent causes rejection.
//
// `extEvaluators` is the per-Verify registry of extension evaluators (see
// SPEC §17.7). The order of resolution is: built-in types are handled by
// the hard-coded `evaluateConstraint` switch; for any constraint whose type
// the switch does not recognize, the registry is consulted; only if no
// entry matches does the verifier return `constraint_unknown`.
func evaluateConstraints(cert *DelegationCert, ctx VerifierContext, now time.Time, extEvaluators map[string]ConstraintEvaluator) error {
	for i, c := range cert.Constraints {
		err := evaluateConstraint(c, cert.CertID, ctx, now)
		// If the built-in switch returned `unknownConstraintError`, the type
		// is unknown to the SDK proper. Try the extension registry before
		// failing closed.
		if _, isUnknown := err.(unknownConstraintError); isUnknown && extEvaluators != nil {
			if ev, ok := extEvaluators[string(c.Type)]; ok {
				err = ev.Evaluate(c, cert.CertID, ctx, now)
				// Honor wrapped ErrConstraintUnverifiable from extension
				// evaluators by translating to the SDK's sentinel.
				if err != nil && errors.Is(err, ErrConstraintUnverifiable) {
					err = errConstraintUnverifiable(err.Error())
				}
			}
		}
		if err != nil {
			return fmt.Errorf("constraint[%d] (%s): %w", i, c.Type, err)
		}
	}
	return nil
}

func evaluateConstraint(c Constraint, certID string, ctx VerifierContext, now time.Time) error {
	switch c.Type {
	case ConstraintResourcePath:
		// SPEC §5.7.3. Absent context → constraint_unverifiable; present but
		// unacceptable context (mismatch, invalid path) → constraint_denied.
		// Byte-exact comparison throughout: no normalization, no decoding.
		if !ctx.HasResource || ctx.RequestedResourceID == "" {
			return errConstraintUnverifiable("no requested resource in context")
		}
		if c.ResourceID == "" {
			return fmt.Errorf("malformed resource_path: resource_id is required")
		}
		if len(c.ResourceID) > MaxIdentifierLengthBytes {
			return fmt.Errorf("malformed resource_path: resource_id exceeds MAX_IDENTIFIER_LENGTH_BYTES")
		}
		if ctx.RequestedResourceID != c.ResourceID {
			return fmt.Errorf("requested resource does not match the authorized resource")
		}
		if c.PathPrefix == "" {
			// Absent path_prefix authorizes the entire named resource.
			return nil
		}
		if _, err := NormalizeResourcePath(c.PathPrefix); err != nil {
			// Externally created cert with an invalid prefix: fail closed
			// as constraint_denied (SPEC §5.7.3).
			return fmt.Errorf("malformed path_prefix: %v", err)
		}
		if ctx.RequestedPath == "" {
			return errConstraintUnverifiable("no requested path in context")
		}
		if _, err := NormalizeResourcePath(ctx.RequestedPath); err != nil {
			// Supplied-but-invalid context is unacceptable, not absent.
			return fmt.Errorf("invalid requested path: %v", err)
		}
		if !ResourcePathMatches(c.PathPrefix, ctx.RequestedPath) {
			return fmt.Errorf("requested path %s is outside the authorized prefix %s", fmtQuoted(ctx.RequestedPath), fmtQuoted(c.PathPrefix))
		}
		return nil

	case ConstraintGeoCircle:
		if !ctx.HasLocation {
			return errConstraintUnverifiable("no current location in context")
		}
		if !allFinite(c.Lat, c.Lon, c.RadiusM) {
			return errNonFiniteParams(c.Type)
		}
		if !validLocation(ctx.CurrentLat, ctx.CurrentLon) {
			return errInvalidLocation
		}
		d := haversineMeters(ctx.CurrentLat, ctx.CurrentLon, c.Lat, c.Lon)
		if !(d <= c.RadiusM) {
			return fmt.Errorf("outside allowed radius: %.1fm > %.1fm", d, c.RadiusM)
		}
		return nil

	case ConstraintGeoPolygon:
		if !ctx.HasLocation {
			return errConstraintUnverifiable("no current location in context")
		}
		if len(c.Points) < 3 {
			return fmt.Errorf("polygon has fewer than 3 points")
		}
		for _, p := range c.Points {
			if !allFinite(p[0], p[1]) {
				return errNonFiniteParams(c.Type)
			}
		}
		if !validLocation(ctx.CurrentLat, ctx.CurrentLon) {
			return errInvalidLocation
		}
		// v1 polygon is defined over equirectangular projection — correct
		// for small regions, incorrect for anti-meridian-crossing shapes.
		// Fail closed rather than silently return wrong answers. SPEC §5.7.2
		// documents the v1 small-region limitation; geodesic semantics are v2.
		if polygonSpansAntimeridian(c.Points) {
			return fmt.Errorf("geo_polygon spans >180° longitude — v1 semantics are undefined for anti-meridian-crossing polygons (see SPEC §5.7.2)")
		}
		if !pointInPolygon(ctx.CurrentLat, ctx.CurrentLon, c.Points) {
			return fmt.Errorf("outside allowed polygon")
		}
		return nil

	case ConstraintGeoBBox:
		if !ctx.HasLocation {
			return errConstraintUnverifiable("no current location in context")
		}
		if !allFinite(c.MinLat, c.MaxLat, c.MinLon, c.MaxLon, c.MinAltM, c.MaxAltM) {
			return errNonFiniteParams(c.Type)
		}
		if !validLocation(ctx.CurrentLat, ctx.CurrentLon) {
			return errInvalidLocation
		}
		// Comparisons are written as "must be inside" so that any value
		// that slipped past validation (NaN compares false) is denied.
		if !(ctx.CurrentLat >= c.MinLat && ctx.CurrentLat <= c.MaxLat) {
			return fmt.Errorf("latitude %.6f outside [%.6f, %.6f]", ctx.CurrentLat, c.MinLat, c.MaxLat)
		}
		// Anti-meridian-aware longitude check (SPEC §5.7.2).
		//   MinLon <= MaxLon → ordinary bbox, lon must be in [MinLon, MaxLon]
		//   MinLon >  MaxLon → bbox wraps the 180° meridian (e.g.,
		//     MinLon=170, MaxLon=-170 = "from 170°E through 180 to -170°W")
		//     — inside iff lon >= MinLon OR lon <= MaxLon.
		if c.MinLon <= c.MaxLon {
			if !(ctx.CurrentLon >= c.MinLon && ctx.CurrentLon <= c.MaxLon) {
				return fmt.Errorf("longitude %.6f outside [%.6f, %.6f]",
					ctx.CurrentLon, c.MinLon, c.MaxLon)
			}
		} else {
			if !(ctx.CurrentLon >= c.MinLon || ctx.CurrentLon <= c.MaxLon) {
				return fmt.Errorf("longitude %.6f outside wrapped [%.6f, %.6f]",
					ctx.CurrentLon, c.MinLon, c.MaxLon)
			}
		}
		// Altitude bounds are ignored when both are zero.
		if c.MinAltM != 0 || c.MaxAltM != 0 {
			if !allFinite(ctx.CurrentAltM) {
				return errInvalidAltitude
			}
			if !(ctx.CurrentAltM >= c.MinAltM && ctx.CurrentAltM <= c.MaxAltM) {
				return fmt.Errorf("altitude %.1fm outside [%.1fm, %.1fm]", ctx.CurrentAltM, c.MinAltM, c.MaxAltM)
			}
		}
		return nil

	case ConstraintTimeWindow:
		if c.TZ == "" || c.Start == "" || c.End == "" {
			return fmt.Errorf("malformed time_window: tz/start/end required")
		}
		// Start, end, then zone: the same order in every SDK, so a cert with
		// several faults gets the same error_reason everywhere.
		start, err := parseHHMM(c.Start)
		if err != nil {
			return fmt.Errorf("bad start time: %s", c.Start)
		}
		end, err := parseHHMM(c.End)
		if err != nil {
			return fmt.Errorf("bad end time: %s", c.End)
		}
		// Zones come from the pinned IANA release embedded for v2 (SPEC-v2
		// §5.2), matched exactly. time.LoadLocation would read the host's
		// zone files, which can fold case, and would resolve "Local" to the
		// verifier's own zone, so the verdict would depend on the machine.
		loc, err := tzdbv2.Load(c.TZ)
		if err != nil {
			return fmt.Errorf("unknown timezone %q", c.TZ)
		}
		local := now.In(loc)
		cur := local.Hour()*60 + local.Minute()
		if start <= end {
			// Non-wrapping window.
			if cur < start || cur > end {
				return fmt.Errorf("current %02d:%02d outside [%s, %s] %s",
					local.Hour(), local.Minute(), c.Start, c.End, c.TZ)
			}
		} else {
			// Wrapping window (e.g. 22:00 to 06:00).
			if cur < start && cur > end {
				return fmt.Errorf("current %02d:%02d outside wrapped [%s, %s] %s",
					local.Hour(), local.Minute(), c.Start, c.End, c.TZ)
			}
		}
		return nil

	case ConstraintMaxSpeedMps:
		if !ctx.HasSpeed {
			return errConstraintUnverifiable("no current speed in context")
		}
		if !allFinite(c.MaxMps) {
			return errNonFiniteParams(c.Type)
		}
		if !(allFinite(ctx.CurrentSpeedMps) && ctx.CurrentSpeedMps >= 0) {
			return errInvalidSpeed
		}
		if !(ctx.CurrentSpeedMps <= c.MaxMps) {
			return fmt.Errorf("speed %.2fmps exceeds max %.2fmps", ctx.CurrentSpeedMps, c.MaxMps)
		}
		return nil

	case ConstraintMaxAmount:
		if !ctx.HasAmount {
			return errConstraintUnverifiable("no requested amount in context")
		}
		if ctx.RequestedCurrency == "" {
			return errConstraintUnverifiable("no requested currency in context")
		}
		if !allFinite(c.MaxAmount) {
			return errNonFiniteParams(c.Type)
		}
		if !(allFinite(ctx.RequestedAmount) && ctx.RequestedAmount >= 0) {
			return errInvalidAmount
		}
		if ctx.RequestedCurrency != c.Currency {
			return fmt.Errorf("currency mismatch: requested %q, constraint %q", ctx.RequestedCurrency, c.Currency)
		}
		if !(ctx.RequestedAmount <= c.MaxAmount) {
			return fmt.Errorf("amount %.2f %s exceeds max %.2f %s",
				ctx.RequestedAmount, ctx.RequestedCurrency, c.MaxAmount, c.Currency)
		}
		return nil

	case ConstraintMaxRate:
		if ctx.InvocationsInWindow == nil {
			return errConstraintUnverifiable("no rate counter in context")
		}
		if c.Count <= 0 || c.WindowS <= 0 {
			return fmt.Errorf("malformed max_rate: count and window_s must be positive")
		}
		got := ctx.InvocationsInWindow(certID, c.WindowS)
		// A negative count is not a count: the counter could not answer.
		// Fail closed rather than read it as "no invocations".
		if got < 0 {
			return errConstraintUnverifiable(fmt.Sprintf("rate counter returned negative count %d", got))
		}
		if got >= c.Count {
			return fmt.Errorf("rate limit exceeded: %d invocations in last %ds (max %d)",
				got, c.WindowS, c.Count)
		}
		return nil

	default:
		return unknownConstraintError{kind: string(c.Type)}
	}
}

// ---- helpers ----

// Supplied context that is not a usable number is unacceptable, not absent:
// it fails constraint_denied, exactly like an invalid RequestedPath (SPEC
// §5.16). NaN compares false against every bound, so without these checks
// a NaN position, speed or amount would pass. The messages are part of the
// cross-SDK error_reason contract; keep them byte-identical in every SDK.
var (
	errInvalidLocation = errors.New("invalid current location: latitude must be within [-90, 90] and longitude within [-180, 180]")
	errInvalidAltitude = errors.New("invalid current altitude: must be a finite number")
	errInvalidSpeed    = errors.New("invalid current speed: must be a finite, non-negative number")
	errInvalidAmount   = errors.New("invalid requested amount: must be a finite, non-negative number")
)

func errNonFiniteParams(t ConstraintType) error {
	return fmt.Errorf("malformed %s: parameters must be finite numbers", t)
}

func allFinite(xs ...float64) bool {
	for _, x := range xs {
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return false
		}
	}
	return true
}

// validLocation is false for NaN, infinities and out-of-range coordinates.
// Out-of-range values matter too: the haversine formula is periodic, so a
// latitude of 366.25 would otherwise be treated as 6.25.
func validLocation(lat, lon float64) bool {
	return lat >= -90 && lat <= 90 && lon >= -180 && lon <= 180
}

type unverifiableError struct{ reason string }

func (e unverifiableError) Error() string { return "constraint_unverifiable: " + e.reason }
func (e unverifiableError) Unwrap() error { return ErrConstraintUnverifiable }

func errConstraintUnverifiable(reason string) error { return unverifiableError{reason: reason} }

// unknownConstraintError is the sentinel for unknown constraint types. The
// verifier routes to IdentityStatusConstraintUnknown on it rather than
// collapsing to IdentityStatusConstraintDenied, so a cert that carries a
// constraint shape a given verifier version does not understand fails
// explicitly (fail-closed, visible in audit) instead of silently.
type unknownConstraintError struct{ kind string }

func (e unknownConstraintError) Error() string {
	return "constraint_unknown: unknown constraint type " + fmtQuoted(e.kind)
}

// fmtQuoted wraps a string in double quotes for stable error text without
// pulling in strconv's escaping surprises — the constraint-type string is
// always safe ASCII by v1 spec.
func fmtQuoted(s string) string { return "\"" + s + "\"" }

// haversineMeters — great-circle distance on a sphere (WGS-84 mean radius).
// Accurate enough for bounded-radius geofence checks at the meter scale.
func haversineMeters(lat1, lon1, lat2, lon2 float64) float64 {
	const earthRadiusM = 6371000.0
	rad := math.Pi / 180
	dLat := (lat2 - lat1) * rad
	dLon := (lon2 - lon1) * rad
	a := math.Sin(dLat/2)*math.Sin(dLat/2) +
		math.Cos(lat1*rad)*math.Cos(lat2*rad)*math.Sin(dLon/2)*math.Sin(dLon/2)
	return 2 * earthRadiusM * math.Asin(math.Min(1.0, math.Sqrt(a)))
}

// polygonSpansAntimeridian returns true if the polygon's longitudes span
// more than 180°. The only way to span more than half the globe in
// longitude is to cross the anti-meridian, and the equirectangular
// ray-casting below can't handle that — so we refuse these polygons
// up-front (fail-closed) rather than silently compute wrong inclusion.
func polygonSpansAntimeridian(points [][2]float64) bool {
	if len(points) < 3 {
		return false
	}
	minLon, maxLon := points[0][1], points[0][1]
	for _, p := range points {
		if p[1] < minLon {
			minLon = p[1]
		}
		if p[1] > maxLon {
			maxLon = p[1]
		}
	}
	return (maxLon - minLon) > 180
}

// pointInPolygon — standard ray-casting algorithm in equirectangular
// projection. Fine for small polygons (<~100 km diameter); for very large
// polygons use geodesic inclusion instead.
func pointInPolygon(lat, lon float64, poly [][2]float64) bool {
	inside := false
	n := len(poly)
	for i, j := 0, n-1; i < n; i++ {
		xi, yi := poly[i][1], poly[i][0] // lon, lat
		xj, yj := poly[j][1], poly[j][0]
		if ((yi > lat) != (yj > lat)) &&
			(lon < (xj-xi)*(lat-yi)/(yj-yi)+xi) {
			inside = !inside
		}
		j = i
	}
	return inside
}

func isASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }

// parseHHMM — "HH:MM" 24-hour clock → minutes-since-midnight.
func parseHHMM(s string) (int, error) {
	// Exactly two ASCII digits, a colon, two ASCII digits. Without the
	// digit check, s[i]-'0' turns "1/:00" into 09:00.
	if len(s) != 5 || s[2] != ':' || !isASCIIDigit(s[0]) || !isASCIIDigit(s[1]) ||
		!isASCIIDigit(s[3]) || !isASCIIDigit(s[4]) {
		return 0, fmt.Errorf("expected HH:MM, got %q", s)
	}
	h := int(s[0]-'0')*10 + int(s[1]-'0')
	m := int(s[3]-'0')*10 + int(s[4]-'0')
	if h < 0 || h > 23 || m < 0 || m > 59 {
		return 0, fmt.Errorf("out-of-range HH:MM %q", s)
	}
	return h*60 + m, nil
}
