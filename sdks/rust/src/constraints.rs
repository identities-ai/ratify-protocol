//! Constraint evaluation — mirrors Go's constraints.go exactly.
//!
//! Every semantic must produce the same verdict for the same inputs, or
//! cross-language conformance fails.

#[cfg(not(feature = "std"))]
use alloc::{boxed::Box, format, string::String, string::ToString};

use crate::resource_path::{normalize_resource_path, resource_path_matches};
use crate::types::{
    Constraint, ConstraintEvaluator, DelegationCert, VerifierContext, MAX_IDENTIFIER_LENGTH_BYTES,
};

use alloc::collections::BTreeMap;
use jiff::tz::TimeZone;
use jiff::Timestamp;

/// Run every Constraint on cert against the caller-supplied VerifierContext.
/// Return `Ok(())` iff all pass; an error string otherwise.
/// Fail-closed: unknown Type or missing required context field causes rejection.
/// (SPEC §17.7) Unknown built-in types fall through to `ext_evaluators`
/// before failing closed.
pub fn evaluate_constraints<'a>(
    cert: &DelegationCert,
    ctx: &VerifierContext,
    now_sec: i64,
    ext_evaluators: Option<&BTreeMap<String, Box<dyn ConstraintEvaluator + 'a>>>,
) -> Result<(), String> {
    for (i, c) in cert.constraints.iter().enumerate() {
        let mut err = evaluate_constraint(c, &cert.cert_id, ctx, now_sec);
        if let Err(ref msg) = err {
            if msg.starts_with("constraint_unknown:") {
                if let Some(map) = ext_evaluators {
                    if let Some(ev) = map.get(&c.kind) {
                        err = ev.evaluate(c, &cert.cert_id, ctx, now_sec);
                    }
                }
            }
        }
        if let Err(e) = err {
            return Err(format!("constraint[{}] ({}): {}", i, c.kind, e));
        }
    }
    Ok(())
}

// Bound checks are written as "must be inside" (`!(x <= max)`) so a NaN
// fails the check instead of slipping past it.
#[allow(clippy::neg_cmp_op_on_partial_ord)]
pub(crate) fn evaluate_constraint(
    c: &Constraint,
    cert_id: &str,
    ctx: &VerifierContext,
    now_sec: i64,
) -> Result<(), String> {
    match c.kind.as_str() {
        "resource_path" => {
            // SPEC §5.7.3. Absent context → constraint_unverifiable; present
            // but unacceptable context (mismatch, invalid path) →
            // constraint_denied. Byte-exact comparison throughout.
            let requested_id = match ctx.requested_resource_id.as_deref() {
                Some(id) if !id.is_empty() => id,
                _ => {
                    return Err(
                        "constraint_unverifiable: no requested resource in context".into(),
                    )
                }
            };
            if c.resource_id.is_empty() {
                return Err("malformed resource_path: resource_id is required".into());
            }
            if c.resource_id.len() > MAX_IDENTIFIER_LENGTH_BYTES {
                return Err(
                    "malformed resource_path: resource_id exceeds MAX_IDENTIFIER_LENGTH_BYTES"
                        .into(),
                );
            }
            if requested_id != c.resource_id {
                return Err("requested resource does not match the authorized resource".into());
            }
            let prefix = match &c.path_prefix {
                // Absent path_prefix authorizes the entire named resource.
                None => return Ok(()),
                Some(p) => p,
            };
            if let Err(e) = normalize_resource_path(prefix) {
                // Externally created cert with an invalid prefix: fail closed
                // as constraint_denied (SPEC §5.7.3).
                return Err(format!("malformed path_prefix: {}", e));
            }
            let requested_path = ctx.requested_path.as_deref().unwrap_or("");
            if requested_path.is_empty() {
                return Err("constraint_unverifiable: no requested path in context".into());
            }
            if let Err(e) = normalize_resource_path(requested_path) {
                // Supplied-but-invalid context is unacceptable, not absent.
                return Err(format!("invalid requested path: {}", e));
            }
            if !resource_path_matches(prefix, requested_path) {
                return Err(format!(
                    "requested path \"{}\" is outside the authorized prefix \"{}\"",
                    requested_path, prefix
                ));
            }
            Ok(())
        }
        "geo_circle" => {
            let (lat, lon) = match (ctx.current_lat, ctx.current_lon) {
                (Some(a), Some(b)) => (a, b),
                _ => return Err("constraint_unverifiable: no current location in context".into()),
            };
            if !all_finite(&[c.lat, c.lon, c.radius_m]) {
                return Err(non_finite_params(&c.kind));
            }
            if !valid_location(lat, lon) {
                return Err(INVALID_LOCATION.into());
            }
            let d = haversine_meters(lat, lon, c.lat, c.lon);
            if !(d <= c.radius_m) {
                return Err(format!(
                    "outside allowed radius: {:.1}m > {:.1}m",
                    d, c.radius_m
                ));
            }
            Ok(())
        }
        "geo_polygon" => {
            let (lat, lon) = match (ctx.current_lat, ctx.current_lon) {
                (Some(a), Some(b)) => (a, b),
                _ => return Err("constraint_unverifiable: no current location in context".into()),
            };
            if c.points.len() < 3 {
                return Err("polygon has fewer than 3 points".into());
            }
            if !c.points.iter().all(|p| all_finite(&[p[0], p[1]])) {
                return Err(non_finite_params(&c.kind));
            }
            if !valid_location(lat, lon) {
                return Err(INVALID_LOCATION.into());
            }
            // v1 polygon is defined over equirectangular projection — correct
            // for small regions, incorrect for anti-meridian-crossing shapes.
            // Fail closed rather than silently return wrong answers. SPEC §5.7.2
            // documents the v1 small-region limitation; geodesic semantics are v2.
            if polygon_spans_antimeridian(&c.points) {
                return Err("geo_polygon spans >180° longitude — v1 semantics are undefined for anti-meridian-crossing polygons (see SPEC §5.7.2)".into());
            }
            if !point_in_polygon(lat, lon, &c.points) {
                return Err("outside allowed polygon".into());
            }
            Ok(())
        }
        "geo_bbox" => {
            let (lat, lon) = match (ctx.current_lat, ctx.current_lon) {
                (Some(a), Some(b)) => (a, b),
                _ => return Err("constraint_unverifiable: no current location in context".into()),
            };
            let bounds = [c.min_lat, c.max_lat, c.min_lon, c.max_lon, c.min_alt_m, c.max_alt_m];
            if !all_finite(&bounds) {
                return Err(non_finite_params(&c.kind));
            }
            if !valid_location(lat, lon) {
                return Err(INVALID_LOCATION.into());
            }
            // Comparisons are written as "must be inside" so that any value
            // that slipped past validation (NaN compares false) is denied.
            if !(lat >= c.min_lat && lat <= c.max_lat) {
                // Format must match Go's %.6f (fixed 6 decimals) so cross-SDK
                // error_reason strings are byte-identical. Don't change.
                return Err(format!(
                    "latitude {:.6} outside [{:.6}, {:.6}]",
                    lat, c.min_lat, c.max_lat
                ));
            }
            // Anti-meridian-aware longitude check (SPEC §5.7.2).
            //   min_lon <= max_lon → ordinary bbox, lon must be in [min_lon, max_lon]
            //   min_lon >  max_lon → bbox wraps the 180° meridian (e.g.,
            //     min_lon=170, max_lon=-170 = "from 170°E through 180 to -170°W")
            //     — inside iff lon >= min_lon OR lon <= max_lon.
            if c.min_lon <= c.max_lon {
                if !(lon >= c.min_lon && lon <= c.max_lon) {
                    return Err(format!(
                        "longitude {:.6} outside [{:.6}, {:.6}]",
                        lon, c.min_lon, c.max_lon
                    ));
                }
            } else if !(lon >= c.min_lon || lon <= c.max_lon) {
                return Err(format!(
                    "longitude {:.6} outside wrapped [{:.6}, {:.6}]",
                    lon, c.min_lon, c.max_lon
                ));
            }
            let has_alt = c.min_alt_m != 0.0 || c.max_alt_m != 0.0;
            if has_alt {
                let alt = ctx.current_alt_m.ok_or_else(|| {
                    "constraint_unverifiable: no altitude in context but bbox has altitude bounds"
                        .to_string()
                })?;
                if !alt.is_finite() {
                    return Err(INVALID_ALTITUDE.into());
                }
                if !(alt >= c.min_alt_m && alt <= c.max_alt_m) {
                    return Err(format!(
                        "altitude {:.1}m outside [{:.1}m, {:.1}m]",
                        alt, c.min_alt_m, c.max_alt_m
                    ));
                }
            }
            Ok(())
        }
        "time_window" => {
            if c.tz.is_empty() || c.start.is_empty() || c.end.is_empty() {
                return Err("malformed time_window: tz/start/end required".into());
            }
            let start =
                parse_hhmm(&c.start).ok_or_else(|| format!("bad start time: {}", c.start))?;
            let end = parse_hhmm(&c.end).ok_or_else(|| format!("bad end time: {}", c.end))?;
            let zone =
                pinned_zone(&c.tz).ok_or_else(|| format!("unknown timezone \"{}\"", c.tz))?;
            let local = Timestamp::from_second(now_sec)
                .map_err(|_| "time_window: invalid now_sec".to_string())?
                .to_zoned_datetime(zone);
            let (hour, minute) = (i32::from(local.hour()), i32::from(local.minute()));
            let cur = hour * 60 + minute;
            if start <= end {
                if cur < start || cur > end {
                    return Err(format!(
                        "current {:02}:{:02} outside [{}, {}] {}",
                        hour, minute, c.start, c.end, c.tz
                    ));
                }
            } else {
                // Wrapping window (e.g. 22:00 to 06:00).
                if cur < start && cur > end {
                    return Err(format!(
                        "current {:02}:{:02} outside wrapped [{}, {}] {}",
                        hour, minute, c.start, c.end, c.tz
                    ));
                }
            }
            Ok(())
        }
        "max_speed_mps" => {
            let speed = ctx.current_speed_mps.ok_or_else(|| {
                "constraint_unverifiable: no current speed in context".to_string()
            })?;
            if !c.max_mps.is_finite() {
                return Err(non_finite_params(&c.kind));
            }
            if !(speed.is_finite() && speed >= 0.0) {
                return Err(INVALID_SPEED.into());
            }
            if !(speed <= c.max_mps) {
                return Err(format!(
                    "speed {:.2}mps exceeds max {:.2}mps",
                    speed, c.max_mps
                ));
            }
            Ok(())
        }
        "max_amount" => {
            let amount = ctx.requested_amount.ok_or_else(|| {
                "constraint_unverifiable: no requested amount in context".to_string()
            })?;
            // An empty currency is absent, as in Go, where "" is the zero value.
            let req_ccy = ctx
                .requested_currency
                .as_deref()
                .filter(|c| !c.is_empty())
                .ok_or_else(|| {
                    "constraint_unverifiable: no requested currency in context".to_string()
                })?;
            if !c.max_amount.is_finite() {
                return Err(non_finite_params(&c.kind));
            }
            if !(amount.is_finite() && amount >= 0.0) {
                return Err(INVALID_AMOUNT.into());
            }
            if req_ccy != c.currency {
                return Err(format!(
                    "currency mismatch: requested \"{}\", constraint \"{}\"",
                    req_ccy, c.currency
                ));
            }
            if !(amount <= c.max_amount) {
                return Err(format!(
                    "amount {:.2} {} exceeds max {:.2} {}",
                    amount, req_ccy, c.max_amount, c.currency
                ));
            }
            Ok(())
        }
        "max_rate" => {
            let counter = ctx
                .invocations_in_window
                .as_ref()
                .ok_or_else(|| "constraint_unverifiable: no rate counter in context".to_string())?;
            if c.count <= 0 || c.window_s <= 0 {
                return Err("malformed max_rate: count and window_s must be positive".into());
            }
            let got = counter(cert_id, c.window_s);
            // A negative count is not a count: the counter could not answer.
            // Fail closed rather than read it as "no invocations".
            if got < 0 {
                return Err(format!(
                    "constraint_unverifiable: rate counter returned negative count {got}"
                ));
            }
            if got >= c.count {
                return Err(format!(
                    "rate limit exceeded: {} invocations in last {}s (max {})",
                    got, c.window_s, c.count
                ));
            }
            Ok(())
        }
        other => Err(format!(
            // Sentinel prefix routes the verifier to identity_status=constraint_unknown.
            "constraint_unknown: unknown constraint type \"{}\"",
            other
        )),
    }
}

// ---- helpers ----

// Supplied context that is not a usable number is unacceptable, not absent:
// it fails constraint_denied, exactly like an invalid requested_path (SPEC
// §5.16). NaN compares false against every bound, so without these checks a
// NaN position, speed or amount would pass. The messages are part of the
// cross-SDK error_reason contract; keep them byte-identical in every SDK.
const INVALID_LOCATION: &str =
    "invalid current location: latitude must be within [-90, 90] and longitude within [-180, 180]";
const INVALID_ALTITUDE: &str = "invalid current altitude: must be a finite number";
const INVALID_SPEED: &str = "invalid current speed: must be a finite, non-negative number";
const INVALID_AMOUNT: &str = "invalid requested amount: must be a finite, non-negative number";

fn non_finite_params(kind: &str) -> String {
    format!("malformed {}: parameters must be finite numbers", kind)
}

fn all_finite(xs: &[f64]) -> bool {
    xs.iter().all(|x| x.is_finite())
}

/// False for NaN, infinities and out-of-range coordinates. Out-of-range
/// values matter too: the haversine formula is periodic, so a latitude of
/// 366.25 would otherwise be treated as 6.25.
fn valid_location(lat: f64, lon: f64) -> bool {
    (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon)
}

fn haversine_meters(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    let earth_radius_m = 6371000.0_f64;
    let rad = core::f64::consts::PI / 180.0;
    let d_lat = (lat2 - lat1) * rad;
    let d_lon = (lon2 - lon1) * rad;
    let a = (d_lat / 2.0).sin().powi(2)
        + (lat1 * rad).cos() * (lat2 * rad).cos() * (d_lon / 2.0).sin().powi(2);
    2.0 * earth_radius_m * a.sqrt().min(1.0).asin()
}

/// Returns true if the polygon's longitudes span more than 180°. The only
/// way to span more than half the globe in longitude is to cross the
/// anti-meridian, and equirectangular ray-casting can't handle that — so
/// we refuse these polygons up-front (fail-closed). Mirrors Go's
/// polygonSpansAntimeridian.
fn polygon_spans_antimeridian(points: &[[f64; 2]]) -> bool {
    if points.len() < 3 {
        return false;
    }
    let mut min_lon = points[0][1];
    let mut max_lon = points[0][1];
    for p in points {
        if p[1] < min_lon {
            min_lon = p[1];
        }
        if p[1] > max_lon {
            max_lon = p[1];
        }
    }
    (max_lon - min_lon) > 180.0
}

fn point_in_polygon(lat: f64, lon: f64, poly: &[[f64; 2]]) -> bool {
    let mut inside = false;
    let n = poly.len();
    let mut j = n - 1;
    for i in 0..n {
        let (yi, xi) = (poly[i][0], poly[i][1]); // lat, lon
        let (yj, xj) = (poly[j][0], poly[j][1]);
        if ((yi > lat) != (yj > lat)) && lon < (xj - xi) * (lat - yi) / (yj - yi) + xi {
            inside = !inside;
        }
        j = i;
    }
    inside
}

/// Loads an IANA zone from the pinned tzdata release the crate embeds for
/// Protocol v2 (`tzdb`, IANA 2025c), never from the host's zone files.
/// Names match exactly and case-sensitively; `""`, `"Local"`, directories
/// and anything else that is not a zone in that release fail closed.
fn pinned_zone(name: &str) -> Option<TimeZone> {
    let data = crate::tzdb::zone_tzif(name).ok()?;
    TimeZone::tzif(name, &data).ok()
}

pub(crate) fn parse_hhmm(s: &str) -> Option<i32> {
    let b = s.as_bytes();
    // Exactly two ASCII digits, a colon, two ASCII digits. i32::parse alone
    // would accept "+9".
    if b.len() != 5
        || b[2] != b':'
        || ![b[0], b[1], b[3], b[4]].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let h: i32 = s[0..2].parse().ok()?;
    let m: i32 = s[3..5].parse().ok()?;
    if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
        return None;
    }
    Some(h * 60 + m)
}
