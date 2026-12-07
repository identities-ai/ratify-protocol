// Constraint evaluation — mirrors the Go reference constraints.go exactly.
// Every semantic must produce the same verdict for the same inputs, or
// cross-language conformance fails.

import { MAX_IDENTIFIER_LENGTH_BYTES } from "./types.js";
import { IANA_ZONE_NAMES_2025C } from "./tzdb_names_2025c.js";
import type {
  Constraint,
  ConstraintEvaluator,
  DelegationCert,
  VerifierContext,
} from "./types.js";
import {
  normalizeResourcePath,
  resourcePathMatches,
  utf8ByteLength,
} from "./resource_path.js";

/**
 * Run every Constraint on cert against the caller-supplied VerifierContext.
 * Returns null iff all pass; an error string otherwise.
 * Fail-closed: an unknown Type or a constraint whose required context field
 * is absent causes rejection. (SPEC §17.7) When a built-in evaluator does
 * not recognize the constraint type, the registry is consulted before
 * failing closed.
 */
export async function evaluateConstraints(
  cert: DelegationCert,
  ctx: VerifierContext,
  nowSec: number,
  extEvaluators?: Record<string, ConstraintEvaluator>,
): Promise<string | null> {
  const list = cert.constraints ?? [];
  for (let i = 0; i < list.length; i++) {
    let err = evaluateConstraint(list[i]!, cert.cert_id, ctx, nowSec);
    if (err !== null && err.startsWith("constraint_unknown:") && extEvaluators) {
      const ev = extEvaluators[list[i]!.type];
      if (ev) {
        try {
          const r = await ev.evaluate(list[i]!, cert.cert_id, ctx, nowSec);
          if (r === true) {
            err = null;
          } else if (r === "unverifiable") {
            err = "constraint_unverifiable: extension evaluator returned unverifiable";
          } else {
            err = "extension evaluator denied constraint";
          }
        } catch (e: any) {
          err = `extension evaluator threw: ${e?.message ?? e}`;
        }
      }
    }
    if (err !== null) {
      return `constraint[${i}] (${list[i]!.type}): ${err}`;
    }
  }
  return null;
}

function evaluateConstraint(
  c: Constraint,
  certID: string,
  ctx: VerifierContext,
  nowSec: number,
): string | null {
  switch (c.type) {
    case "resource_path": {
      // SPEC §5.7.3. Absent context → constraint_unverifiable; present but
      // unacceptable context (mismatch, invalid path) → constraint_denied.
      // Byte-exact comparison throughout: no normalization, no decoding.
      if (
        !ctx.has_resource ||
        ctx.requested_resource_id === undefined ||
        ctx.requested_resource_id === ""
      ) {
        return "constraint_unverifiable: no requested resource in context";
      }
      if (c.resource_id === undefined || c.resource_id === "") {
        return "malformed resource_path: resource_id is required";
      }
      if (utf8ByteLength(c.resource_id) > MAX_IDENTIFIER_LENGTH_BYTES) {
        return "malformed resource_path: resource_id exceeds MAX_IDENTIFIER_LENGTH_BYTES";
      }
      if (ctx.requested_resource_id !== c.resource_id) {
        return "requested resource does not match the authorized resource";
      }
      if (c.path_prefix === undefined || c.path_prefix === "") {
        // Absent path_prefix authorizes the entire named resource.
        return null;
      }
      try {
        normalizeResourcePath(c.path_prefix);
      } catch (e: any) {
        // Externally created cert with an invalid prefix: fail closed
        // as constraint_denied (SPEC §5.7.3).
        return `malformed path_prefix: ${e?.message ?? e}`;
      }
      if (ctx.requested_path === undefined || ctx.requested_path === "") {
        return "constraint_unverifiable: no requested path in context";
      }
      try {
        normalizeResourcePath(ctx.requested_path);
      } catch (e: any) {
        // Supplied-but-invalid context is unacceptable, not absent.
        return `invalid requested path: ${e?.message ?? e}`;
      }
      if (!resourcePathMatches(c.path_prefix, ctx.requested_path)) {
        return `requested path "${ctx.requested_path}" is outside the authorized prefix "${c.path_prefix}"`;
      }
      return null;
    }

    case "geo_circle": {
      if (ctx.current_lat === undefined || ctx.current_lon === undefined) {
        return "constraint_unverifiable: no current location in context";
      }
      if (c.lat === undefined || c.lon === undefined || c.radius_m === undefined) {
        return "malformed geo_circle: lat/lon/radius_m required";
      }
      if (!allFinite(c.lat, c.lon, c.radius_m)) return nonFiniteParams(c.type);
      if (!validLocation(ctx.current_lat, ctx.current_lon)) return INVALID_LOCATION;
      const d = haversineMeters(ctx.current_lat, ctx.current_lon, c.lat, c.lon);
      if (!(d <= c.radius_m)) {
        return `outside allowed radius: ${fmtFixed(d, 1)}m > ${fmtFixed(c.radius_m, 1)}m`;
      }
      return null;
    }

    case "geo_polygon": {
      if (ctx.current_lat === undefined || ctx.current_lon === undefined) {
        return "constraint_unverifiable: no current location in context";
      }
      if (!c.points || c.points.length < 3) {
        return "polygon has fewer than 3 points";
      }
      if (!c.points.every((p) => allFinite(p[0], p[1]))) return nonFiniteParams(c.type);
      if (!validLocation(ctx.current_lat, ctx.current_lon)) return INVALID_LOCATION;
      // v1 polygon is defined over equirectangular projection — correct
      // for small regions, incorrect for anti-meridian-crossing shapes.
      // Fail closed rather than silently return wrong answers. SPEC §5.7.2
      // documents the v1 small-region limitation; geodesic semantics are v2.
      if (polygonSpansAntimeridian(c.points)) {
        return "geo_polygon spans >180° longitude — v1 semantics are undefined for anti-meridian-crossing polygons (see SPEC §5.7.2)";
      }
      if (!pointInPolygon(ctx.current_lat, ctx.current_lon, c.points)) {
        return "outside allowed polygon";
      }
      return null;
    }

    case "geo_bbox": {
      if (ctx.current_lat === undefined || ctx.current_lon === undefined) {
        return "constraint_unverifiable: no current location in context";
      }
      if (
        c.min_lat === undefined ||
        c.min_lon === undefined ||
        c.max_lat === undefined ||
        c.max_lon === undefined
      ) {
        return "malformed geo_bbox: min/max lat/lon required";
      }
      if (!allFinite(c.min_lat, c.max_lat, c.min_lon, c.max_lon, c.min_alt_m ?? 0, c.max_alt_m ?? 0)) {
        return nonFiniteParams(c.type);
      }
      if (!validLocation(ctx.current_lat, ctx.current_lon)) return INVALID_LOCATION;
      // Comparisons are written as "must be inside" so that any value that
      // slipped past validation (NaN compares false) is denied.
      // Format mirrors Go's %.6f — cross-SDK error_reason parity requires it.
      if (!(ctx.current_lat >= c.min_lat && ctx.current_lat <= c.max_lat)) {
        return `latitude ${fmtFixed(ctx.current_lat, 6)} outside [${fmtFixed(c.min_lat, 6)}, ${fmtFixed(c.max_lat, 6)}]`;
      }
      // Anti-meridian-aware longitude check (SPEC §5.7.2).
      //   min_lon <= max_lon → ordinary bbox, lon must be in [min_lon, max_lon]
      //   min_lon >  max_lon → bbox wraps the 180° meridian (e.g.,
      //     min_lon=170, max_lon=-170 = "from 170°E through 180 to -170°W")
      //     — inside iff lon >= min_lon OR lon <= max_lon.
      if (c.min_lon <= c.max_lon) {
        if (!(ctx.current_lon >= c.min_lon && ctx.current_lon <= c.max_lon)) {
          return `longitude ${fmtFixed(ctx.current_lon, 6)} outside [${fmtFixed(c.min_lon, 6)}, ${fmtFixed(c.max_lon, 6)}]`;
        }
      } else {
        if (!(ctx.current_lon >= c.min_lon || ctx.current_lon <= c.max_lon)) {
          return `longitude ${fmtFixed(ctx.current_lon, 6)} outside wrapped [${fmtFixed(c.min_lon, 6)}, ${fmtFixed(c.max_lon, 6)}]`;
        }
      }
      const hasAlt = (c.min_alt_m ?? 0) !== 0 || (c.max_alt_m ?? 0) !== 0;
      if (hasAlt) {
        const alt = ctx.current_alt_m;
        if (alt === undefined) {
          return "constraint_unverifiable: no altitude in context but bbox has altitude bounds";
        }
        if (!allFinite(alt)) return INVALID_ALTITUDE;
        if (!(alt >= (c.min_alt_m ?? 0) && alt <= (c.max_alt_m ?? 0))) {
          return `altitude ${fmtFixed(alt, 1)}m outside [${fmtFixed((c.min_alt_m ?? 0), 1)}m, ${fmtFixed((c.max_alt_m ?? 0), 1)}m]`;
        }
      }
      return null;
    }

    case "time_window": {
      if (!c.tz || !c.start || !c.end) {
        return "malformed time_window: tz/start/end required";
      }
      const start = parseHHMM(c.start);
      const end = parseHHMM(c.end);
      if (start === null) return `bad start time: ${c.start}`;
      if (end === null) return `bad end time: ${c.end}`;
      // Only exact IANA zone names. Intl matches names without regard to
      // case and also accepts UTC offsets such as "+05:30".
      if (!IANA_ZONE_NAMES_2025C.has(c.tz)) return `unknown timezone "${c.tz}"`;
      // Get current local time in the declared zone.
      let parts: Intl.DateTimeFormatPart[];
      try {
        parts = new Intl.DateTimeFormat("en-US", {
          timeZone: c.tz,
          hour: "2-digit",
          minute: "2-digit",
          hour12: false,
        }).formatToParts(new Date(nowSec * 1000));
      } catch {
        return `unknown timezone "${c.tz}"`;
      }
      let h = Number(parts.find((p) => p.type === "hour")?.value ?? -1);
      const m = Number(parts.find((p) => p.type === "minute")?.value ?? -1);
      if (h < 0 || m < 0) return "time_window: could not resolve local time";
      // Some ICU builds format midnight as 24:00 for en-US + hour12:false.
      // Go reports 00:00, and conformance requires stable error text.
      if (h === 24) h = 0;
      const cur = h * 60 + m;
      if (start <= end) {
        if (cur < start || cur > end) {
          return `current ${fmtHHMM(h, m)} outside [${c.start}, ${c.end}] ${c.tz}`;
        }
      } else {
        // Wrapping window (e.g. 22:00 to 06:00).
        if (cur < start && cur > end) {
          return `current ${fmtHHMM(h, m)} outside wrapped [${c.start}, ${c.end}] ${c.tz}`;
        }
      }
      return null;
    }

    case "max_speed_mps": {
      if (ctx.current_speed_mps === undefined) {
        return "constraint_unverifiable: no current speed in context";
      }
      if (c.max_mps === undefined) {
        return "malformed max_speed_mps: max_mps required";
      }
      if (!allFinite(c.max_mps)) return nonFiniteParams(c.type);
      if (!(allFinite(ctx.current_speed_mps) && ctx.current_speed_mps >= 0)) return INVALID_SPEED;
      if (!(ctx.current_speed_mps <= c.max_mps)) {
        return `speed ${fmtFixed(ctx.current_speed_mps, 2)}mps exceeds max ${fmtFixed(c.max_mps, 2)}mps`;
      }
      return null;
    }

    case "max_amount": {
      if (ctx.requested_amount === undefined) {
        return "constraint_unverifiable: no requested amount in context";
      }
      if (ctx.requested_currency === undefined || ctx.requested_currency === "") {
        return "constraint_unverifiable: no requested currency in context";
      }
      if (c.max_amount === undefined || !c.currency) {
        return "malformed max_amount: max_amount/currency required";
      }
      if (!allFinite(c.max_amount)) return nonFiniteParams(c.type);
      if (!(allFinite(ctx.requested_amount) && ctx.requested_amount >= 0)) return INVALID_AMOUNT;
      if (ctx.requested_currency !== c.currency) {
        return `currency mismatch: requested "${ctx.requested_currency}", constraint "${c.currency}"`;
      }
      if (!(ctx.requested_amount <= c.max_amount)) {
        return `amount ${fmtFixed(ctx.requested_amount, 2)} ${ctx.requested_currency} exceeds max ${fmtFixed(c.max_amount, 2)} ${c.currency}`;
      }
      return null;
    }

    case "max_rate": {
      if (!ctx.invocations_in_window) {
        return "constraint_unverifiable: no rate counter in context";
      }
      if (!c.count || !c.window_s || c.count <= 0 || c.window_s <= 0) {
        return "malformed max_rate: count and window_s must be positive";
      }
      const got = ctx.invocations_in_window(certID, c.window_s);
      // A negative count is not a count: the counter could not answer.
      // Fail closed rather than read it as "no invocations". NaN, infinity
      // and non-numbers are refused too: NaN compares false against the
      // limit and would otherwise pass. Same text as Python.
      if (typeof got !== "number" || !Number.isFinite(got)) {
        return "constraint_unverifiable: rate counter returned an invalid count";
      }
      if (got < 0) {
        return `constraint_unverifiable: rate counter returned negative count ${String(got)}`;
      }
      if (got >= c.count) {
        return `rate limit exceeded: ${got} invocations in last ${c.window_s}s (max ${c.count})`;
      }
      return null;
    }

    default:
      // Sentinel prefix so the verifier can route to
      // identity_status=constraint_unknown. Matches the Go reference's
      // unknownConstraintError shape.
      return `constraint_unknown: unknown constraint type "${String((c as { type: unknown }).type)}"`;
  }
}

// ---- helpers ----

// Supplied context that is not a usable number is unacceptable, not absent:
// it fails constraint_denied, exactly like an invalid requested_path (SPEC
// §5.16). NaN compares false against every bound, so without these checks a
// NaN position, speed or amount would pass. The messages are part of the
// cross-SDK error_reason contract; keep them byte-identical in every SDK.
const INVALID_LOCATION =
  "invalid current location: latitude must be within [-90, 90] and longitude within [-180, 180]";
const INVALID_ALTITUDE = "invalid current altitude: must be a finite number";
const INVALID_SPEED = "invalid current speed: must be a finite, non-negative number";
const INVALID_AMOUNT = "invalid requested amount: must be a finite, non-negative number";

// fmtFixed formats like Go's %.Nf (and Python and Rust): the exact binary
// value rounded half to even, never an exponent. toFixed rounds an exact tie
// up (1.125 -> "1.13" where Go gives "1.12") and switches to an exponent at
// 1e21, so error_reason text diverged across SDKs.
function fmtFixed(x: number, digits: number): string {
  if (!Number.isFinite(x)) return String(x);
  const neg = x < 0 || Object.is(x, -0);
  const a = Math.abs(x);
  // toFixed(100) is exact for |x| < 1e21; at or above that x is an integer.
  const exact = a < 1e21 ? a.toFixed(100) : `${BigInt(a)}.`;
  const [intPart, fracRaw = ""] = exact.split(".");
  const frac = fracRaw.padEnd(digits + 1, "0");
  let kept = intPart + frac.slice(0, digits);
  const rest = frac.slice(digits);
  const lastOdd = Number(kept.charAt(kept.length - 1)) % 2 === 1;
  const first = rest.charAt(0);
  const roundUp = first > "5" || (first === "5" && (/[1-9]/.test(rest.slice(1)) || lastOdd));
  if (roundUp) {
    const d = kept.split("");
    let i = d.length - 1;
    while (i >= 0 && d[i] === "9") d[i--] = "0";
    if (i >= 0) d[i] = String(Number(d[i]) + 1);
    else d.unshift("1");
    kept = d.join("");
  }
  const ip = kept.slice(0, kept.length - digits);
  const fp = kept.slice(kept.length - digits);
  return (neg ? "-" : "") + (digits > 0 ? `${ip}.${fp}` : ip);
}

function nonFiniteParams(type: string): string {
  return `malformed ${type}: parameters must be finite numbers`;
}

// Number.isFinite is also false for non-numbers, so a string or null that
// reached the context through an untyped caller is refused too.
function allFinite(...xs: unknown[]): boolean {
  return xs.every((x) => Number.isFinite(x));
}

// False for NaN, infinities and out-of-range coordinates. Out-of-range
// values matter too: the haversine formula is periodic, so a latitude of
// 366.25 would otherwise be treated as 6.25.
function validLocation(lat: unknown, lon: unknown): boolean {
  return (
    allFinite(lat, lon) &&
    (lat as number) >= -90 &&
    (lat as number) <= 90 &&
    (lon as number) >= -180 &&
    (lon as number) <= 180
  );
}

function haversineMeters(
  lat1: number,
  lon1: number,
  lat2: number,
  lon2: number,
): number {
  const earthRadiusM = 6371000;
  const rad = Math.PI / 180;
  const dLat = (lat2 - lat1) * rad;
  const dLon = (lon2 - lon1) * rad;
  const a =
    Math.sin(dLat / 2) ** 2 +
    Math.cos(lat1 * rad) * Math.cos(lat2 * rad) * Math.sin(dLon / 2) ** 2;
  return 2 * earthRadiusM * Math.asin(Math.min(1, Math.sqrt(a)));
}

/**
 * Returns true if the polygon's longitudes span more than 180°. The only
 * way to span more than half the globe in longitude is to cross the
 * anti-meridian, and equirectangular ray-casting can't handle that — so
 * we refuse these polygons up-front (fail-closed) rather than silently
 * compute wrong inclusion. Mirrors Go's polygonSpansAntimeridian.
 */
function polygonSpansAntimeridian(points: [number, number][]): boolean {
  if (points.length < 3) return false;
  let minLon = points[0]![1];
  let maxLon = points[0]![1];
  for (const p of points) {
    if (p[1] < minLon) minLon = p[1];
    if (p[1] > maxLon) maxLon = p[1];
  }
  return maxLon - minLon > 180;
}

function pointInPolygon(
  lat: number,
  lon: number,
  poly: [number, number][],
): boolean {
  let inside = false;
  const n = poly.length;
  for (let i = 0, j = n - 1; i < n; j = i++) {
    const [yi, xi] = poly[i]!; // [lat, lon]
    const [yj, xj] = poly[j]!;
    if (
      ((yi > lat) !== (yj > lat)) &&
      lon < ((xj - xi) * (lat - yi)) / (yj - yi) + xi
    ) {
      inside = !inside;
    }
  }
  return inside;
}

function parseHHMM(s: string): number | null {
  // Exactly two ASCII digits, a colon, two ASCII digits. Number() alone
  // would accept " 9", "+9" and "9.".
  if (!/^[0-9]{2}:[0-9]{2}$/.test(s)) return null;
  const h = Number(s.slice(0, 2));
  const m = Number(s.slice(3, 5));
  if (h < 0 || h > 23 || m < 0 || m > 59) return null;
  return h * 60 + m;
}

function fmtHHMM(h: number, m: number): string {
  return `${h.toString().padStart(2, "0")}:${m.toString().padStart(2, "0")}`;
}
