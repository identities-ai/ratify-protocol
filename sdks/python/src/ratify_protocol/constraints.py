"""Constraint evaluation — mirrors Go's constraints.go exactly.

Every semantic must produce the same verdict for the same inputs, or
cross-language conformance fails.
"""
from __future__ import annotations

import dataclasses
import decimal
import functools
import importlib.resources
import math
import numbers
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .canonical import _encode_float, to_binary64
from .resource_path import normalize_resource_path, resource_path_matches
from .types import (
    MAX_IDENTIFIER_LENGTH_BYTES,
    Constraint,
    DelegationCert,
    VerifierContext,
)


def evaluate_constraints(
    cert: DelegationCert,
    ctx: VerifierContext | None,
    now_sec: int,
    ext_evaluators: dict | None = None,
) -> str | None:
    """Run every Constraint on cert against the caller-supplied
    VerifierContext. Return None iff all pass; error message otherwise.

    Fail-closed: unknown Type or missing required context field causes
    rejection. (SPEC §17.7) Unknown built-in types fall through to
    ``ext_evaluators`` before failing closed.
    """
    if ctx is None:
        ctx = VerifierContext()
    for i, c in enumerate(cert.constraints or []):
        err = _evaluate_constraint(c, cert.cert_id, ctx, now_sec)
        if (
            err is not None
            and err.startswith("constraint_unknown:")
            and ext_evaluators
        ):
            ev = ext_evaluators.get(c.type)
            if ev is not None:
                try:
                    allow, reason = ev.evaluate(c, cert.cert_id, ctx, now_sec)
                    if allow:
                        err = None
                    elif reason and reason.startswith("constraint_unverifiable"):
                        err = reason
                    else:
                        err = reason or "extension evaluator denied constraint"
                except Exception as e:  # noqa: BLE001
                    err = f"extension evaluator threw: {e}"
        if err is not None:
            return f"constraint[{i}] ({c.type}): {err}"
    return None


def _evaluate_constraint(
    c: Constraint,
    cert_id: str,
    ctx: VerifierContext,
    now_sec: int,
) -> str | None:
    t = c.type
    ctx = _as_binary64_context(ctx)
    c = _as_binary64_constraint(c)
    if t == "resource_path":
        # SPEC §5.7.3. Absent context -> constraint_unverifiable; present but
        # unacceptable context (mismatch, invalid path) -> constraint_denied.
        # Byte-exact comparison throughout: no normalization, no decoding.
        if not ctx.has_resource or ctx.requested_resource_id == "":
            return "constraint_unverifiable: no requested resource in context"
        if c.resource_id == "":
            return "malformed resource_path: resource_id is required"
        if len(c.resource_id.encode("utf-8")) > MAX_IDENTIFIER_LENGTH_BYTES:
            return "malformed resource_path: resource_id exceeds MAX_IDENTIFIER_LENGTH_BYTES"
        if ctx.requested_resource_id != c.resource_id:
            return "requested resource does not match the authorized resource"
        if c.path_prefix == "":
            # Absent path_prefix authorizes the entire named resource.
            return None
        try:
            normalize_resource_path(c.path_prefix)
        except ValueError as e:
            # Externally created cert with an invalid prefix: fail closed as
            # constraint_denied (SPEC §5.7.3).
            return f"malformed path_prefix: {e}"
        if ctx.requested_path == "":
            return "constraint_unverifiable: no requested path in context"
        try:
            normalize_resource_path(ctx.requested_path)
        except ValueError as e:
            # Supplied-but-invalid context is unacceptable, not absent.
            return f"invalid requested path: {e}"
        if not resource_path_matches(c.path_prefix, ctx.requested_path):
            return (
                f'requested path "{ctx.requested_path}" is outside the '
                f'authorized prefix "{c.path_prefix}"'
            )
        return None

    if t == "geo_circle":
        if ctx.current_lat is None or ctx.current_lon is None:
            return "constraint_unverifiable: no current location in context"
        if not _all_finite(c.lat, c.lon, c.radius_m):
            return _non_finite_params(t)
        if not _valid_location(ctx.current_lat, ctx.current_lon):
            return _INVALID_LOCATION
        # float() after validation: a Decimal or Fraction location is
        # accepted, but the trigonometry below needs binary floats.
        d = _haversine_meters(float(ctx.current_lat), float(ctx.current_lon), c.lat, c.lon)
        if not (d <= c.radius_m):
            return f"outside allowed radius: {d:.1f}m > {c.radius_m:.1f}m"
        return None

    if t == "geo_polygon":
        if ctx.current_lat is None or ctx.current_lon is None:
            return "constraint_unverifiable: no current location in context"
        if not c.points or len(c.points) < 3:
            return "polygon has fewer than 3 points"
        if not all(_all_finite(p[0], p[1]) for p in c.points):
            return _non_finite_params(t)
        if not _valid_location(ctx.current_lat, ctx.current_lon):
            return _INVALID_LOCATION
        # v1 polygon is defined over equirectangular projection — correct
        # for small regions, incorrect for anti-meridian-crossing shapes.
        # Fail closed rather than silently return wrong answers. SPEC §5.7.2
        # documents the v1 small-region limitation; geodesic semantics are v2.
        if _polygon_spans_antimeridian(c.points):
            return "geo_polygon spans >180° longitude — v1 semantics are undefined for anti-meridian-crossing polygons (see SPEC §5.7.2)"
        if not _point_in_polygon(float(ctx.current_lat), float(ctx.current_lon), c.points):
            return "outside allowed polygon"
        return None

    if t == "geo_bbox":
        if ctx.current_lat is None or ctx.current_lon is None:
            return "constraint_unverifiable: no current location in context"
        if not _all_finite(c.min_lat, c.max_lat, c.min_lon, c.max_lon, c.min_alt_m, c.max_alt_m):
            return _non_finite_params(t)
        if not _valid_location(ctx.current_lat, ctx.current_lon):
            return _INVALID_LOCATION
        # Comparisons are written as "must be inside" so that any value that
        # slipped past validation (NaN compares false) is denied.
        # Format mirrors Go's %.6f — cross-SDK error_reason parity requires it.
        if not (c.min_lat <= ctx.current_lat <= c.max_lat):
            return f"latitude {ctx.current_lat:.6f} outside [{c.min_lat:.6f}, {c.max_lat:.6f}]"
        # Anti-meridian-aware longitude check (SPEC §5.7.2).
        #   min_lon <= max_lon → ordinary bbox, lon must be in [min_lon, max_lon]
        #   min_lon >  max_lon → bbox wraps the 180° meridian (e.g.,
        #     min_lon=170, max_lon=-170 = "from 170°E through 180 to -170°W")
        #     — inside iff lon >= min_lon OR lon <= max_lon.
        if c.min_lon <= c.max_lon:
            if not (c.min_lon <= ctx.current_lon <= c.max_lon):
                return f"longitude {ctx.current_lon:.6f} outside [{c.min_lon:.6f}, {c.max_lon:.6f}]"
        else:
            if not (ctx.current_lon >= c.min_lon or ctx.current_lon <= c.max_lon):
                return f"longitude {ctx.current_lon:.6f} outside wrapped [{c.min_lon:.6f}, {c.max_lon:.6f}]"
        has_alt = c.min_alt_m != 0.0 or c.max_alt_m != 0.0
        if has_alt:
            if ctx.current_alt_m is None:
                return "constraint_unverifiable: no altitude in context but bbox has altitude bounds"
            if not _all_finite(ctx.current_alt_m):
                return _INVALID_ALTITUDE
            if not (c.min_alt_m <= ctx.current_alt_m <= c.max_alt_m):
                return f"altitude {ctx.current_alt_m:.1f}m outside [{c.min_alt_m:.1f}m, {c.max_alt_m:.1f}m]"
        return None

    if t == "time_window":
        if not c.tz or not c.start or not c.end:
            return "malformed time_window: tz/start/end required"
        start = _parse_hhmm(c.start)
        end = _parse_hhmm(c.end)
        if start is None:
            return f"bad start time: {c.start}"
        if end is None:
            return f"bad end time: {c.end}"
        # Only exact IANA zone names: host zone files may fold case or hold
        # files that are not zones, and a malformed key raises ValueError.
        try:
            if c.tz not in _iana_zone_names():
                raise ZoneInfoNotFoundError(c.tz)
            zone = ZoneInfo(c.tz)
        except (ZoneInfoNotFoundError, ValueError, OSError):
            return f'unknown timezone "{c.tz}"'
        local = datetime.fromtimestamp(now_sec, tz=timezone.utc).astimezone(zone)
        cur = local.hour * 60 + local.minute
        if start <= end:
            if cur < start or cur > end:
                return f"current {local.hour:02d}:{local.minute:02d} outside [{c.start}, {c.end}] {c.tz}"
        else:
            # Wrapping window (e.g. 22:00 to 06:00).
            if cur < start and cur > end:
                return f"current {local.hour:02d}:{local.minute:02d} outside wrapped [{c.start}, {c.end}] {c.tz}"
        return None

    if t == "max_speed_mps":
        if ctx.current_speed_mps is None:
            return "constraint_unverifiable: no current speed in context"
        if not _all_finite(c.max_mps):
            return _non_finite_params(t)
        if not (_all_finite(ctx.current_speed_mps) and ctx.current_speed_mps >= 0):
            return _INVALID_SPEED
        if not (ctx.current_speed_mps <= c.max_mps):
            return f"speed {ctx.current_speed_mps:.2f}mps exceeds max {c.max_mps:.2f}mps"
        return None

    if t == "max_amount":
        if ctx.requested_amount is None:
            return "constraint_unverifiable: no requested amount in context"
        if not ctx.requested_currency:
            return "constraint_unverifiable: no requested currency in context"
        if not _all_finite(c.max_amount):
            return _non_finite_params(t)
        if not (_all_finite(ctx.requested_amount) and ctx.requested_amount >= 0):
            return _INVALID_AMOUNT
        if ctx.requested_currency != c.currency:
            return f'currency mismatch: requested "{ctx.requested_currency}", constraint "{c.currency}"'
        if not (ctx.requested_amount <= c.max_amount):
            return f"amount {ctx.requested_amount:.2f} {ctx.requested_currency} exceeds max {c.max_amount:.2f} {c.currency}"
        return None

    if t == "max_rate":
        if ctx.invocations_in_window is None:
            return "constraint_unverifiable: no rate counter in context"
        if c.count <= 0 or c.window_s <= 0:
            return "malformed max_rate: count and window_s must be positive"
        got = ctx.invocations_in_window(cert_id, c.window_s)
        # A negative count is not a count: the counter could not answer.
        # Fail closed rather than read it as "no invocations". NaN and
        # non-numbers are refused the same way (as TypeScript does): NaN
        # compares false against every bound and would otherwise pass.
        # NaN, infinity and non-numbers are refused too (as in TypeScript):
        # NaN compares false against the limit and would otherwise pass.
        # The count is read as binary64 without comparisons that can raise
        # (Decimal("sNaN") traps on ==), and printed as the other SDKs do.
        n = to_binary64(got)
        if n is None or not math.isfinite(n):
            return "constraint_unverifiable: rate counter returned an invalid count"
        shown = _encode_float(n)
        if n < 0:
            return f"constraint_unverifiable: rate counter returned negative count {shown}"
        if n >= c.count:
            return f"rate limit exceeded: {shown} invocations in last {c.window_s}s (max {c.count})"
        return None

    # Sentinel prefix lets verify.py route to identity_status=constraint_unknown.
    # Matches Go reference unknownConstraintError shape.
    return f'constraint_unknown: unknown constraint type "{t}"'


# ---- helpers ----


def _haversine_meters(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    """Great-circle distance on a sphere (WGS-84 mean radius)."""
    earth_radius_m = 6371000.0
    rad = math.pi / 180
    d_lat = (lat2 - lat1) * rad
    d_lon = (lon2 - lon1) * rad
    a = (
        math.sin(d_lat / 2) ** 2
        + math.cos(lat1 * rad) * math.cos(lat2 * rad) * math.sin(d_lon / 2) ** 2
    )
    return 2 * earth_radius_m * math.asin(min(1.0, math.sqrt(a)))


def _polygon_spans_antimeridian(points: list[list[float]]) -> bool:
    """Return True if the polygon's longitudes span more than 180°.

    The only way to span more than half the globe in longitude is to
    cross the anti-meridian, and equirectangular ray-casting can't handle
    that — so we refuse these polygons up-front (fail-closed) rather than
    silently compute wrong inclusion. Mirrors Go's polygonSpansAntimeridian.
    """
    if len(points) < 3:
        return False
    min_lon = points[0][1]
    max_lon = points[0][1]
    for p in points:
        if p[1] < min_lon:
            min_lon = p[1]
        if p[1] > max_lon:
            max_lon = p[1]
    return (max_lon - min_lon) > 180


def _point_in_polygon(lat: float, lon: float, poly: list[list[float]]) -> bool:
    """Ray casting in equirectangular projection. Fine for small polygons."""
    inside = False
    n = len(poly)
    j = n - 1
    for i in range(n):
        yi, xi = poly[i][0], poly[i][1]  # lat, lon
        yj, xj = poly[j][0], poly[j][1]
        if ((yi > lat) != (yj > lat)) and lon < (xj - xi) * (lat - yi) / (yj - yi) + xi:
            inside = not inside
        j = i
    return inside


@functools.lru_cache(maxsize=1)
def _iana_zone_names() -> frozenset[str]:
    """The exact zone names listed by the required tzdata package. Names are
    matched here byte for byte, never through the filesystem."""
    try:
        text = importlib.resources.files("tzdata").joinpath("zones").read_text(encoding="utf-8")
    except (ImportError, OSError):
        return frozenset()
    return frozenset(line for line in text.splitlines() if line)


# Supplied context that is not a usable number is unacceptable, not absent:
# it fails constraint_denied, exactly like an invalid requested_path (SPEC
# §5.16). NaN compares false against every bound, so without these checks a
# NaN position, speed or amount would pass. Python's json module and
# pydantic accept NaN and Infinity by default, so these values reach callers
# easily. The messages are part of the cross-SDK error_reason contract; keep
# them byte-identical in every SDK.
_INVALID_LOCATION = (
    "invalid current location: latitude must be within [-90, 90] "
    "and longitude within [-180, 180]"
)
_INVALID_ALTITUDE = "invalid current altitude: must be a finite number"
_INVALID_SPEED = "invalid current speed: must be a finite, non-negative number"
_INVALID_AMOUNT = "invalid requested amount: must be a finite, non-negative number"


_NUMERIC_CONTEXT_FIELDS = (
    "current_lat",
    "current_lon",
    "current_alt_m",
    "current_speed_mps",
    "requested_amount",
)


def _as_binary64(x: Any) -> Any:
    """A Decimal, Fraction or int becomes the float the other SDKs would
    receive, so every check compares binary64 values exactly as they do. A
    value too large for a float becomes infinity and is then refused.
    Anything that is not a number (bool, str, None) is returned unchanged
    for the validity checks to refuse or treat as absent."""
    v = to_binary64(x)
    return x if v is None else v


def _as_binary64_context(ctx: VerifierContext) -> VerifierContext:
    changes = {f: _as_binary64(getattr(ctx, f)) for f in _NUMERIC_CONTEXT_FIELDS}
    return dataclasses.replace(ctx, **changes)


_FLOAT_CONSTRAINT_FIELDS = (
    "lat", "lon", "radius_m", "min_lat", "min_lon", "max_lat", "max_lon",
    "min_alt_m", "max_alt_m", "max_mps", "max_amount",
)


def _as_binary64_constraint(c: Constraint) -> Constraint:
    """The constraint's float fields as the binary64 values its signed bytes
    carry and Go evaluates, so a Decimal bound that rounds to 0 or to 1 is
    judged as 0 or 1. Values that are not numbers stay as they are for the
    validity checks to refuse."""

    def conv(x: Any) -> Any:
        try:
            return _as_binary64(x)
        except (ArithmeticError, TypeError, ValueError):
            return x

    changes = {f: conv(getattr(c, f)) for f in _FLOAT_CONSTRAINT_FIELDS}
    if isinstance(c.points, (list, tuple)):
        changes["points"] = [
            [conv(a) for a in pt] if isinstance(pt, (list, tuple)) else pt for pt in c.points
        ]
    return dataclasses.replace(c, **changes)


def _non_finite_params(t: str) -> str:
    return f"malformed {t}: parameters must be finite numbers"


def _all_finite(*xs: Any) -> bool:
    """True only for finite real numbers (int, float, Decimal, Fraction).
    bool is excluded, and so is anything that is not a number (a string from
    an untyped caller, for example)."""
    for x in xs:
        if isinstance(x, bool) or not isinstance(x, (numbers.Real, decimal.Decimal)):
            return False
        try:
            if not math.isfinite(x):
                return False
        except (ValueError, OverflowError):  # Decimal('sNaN'), huge Fraction
            return False
    return True


def _valid_location(lat: Any, lon: Any) -> bool:
    """False for NaN, infinities and out-of-range coordinates. Out-of-range
    values matter too: the haversine formula is periodic, so a latitude of
    366.25 would otherwise be treated as 6.25."""
    return _all_finite(lat, lon) and -90 <= lat <= 90 and -180 <= lon <= 180


def _parse_hhmm(s: str) -> int | None:
    # Exactly two ASCII digits, a colon, two ASCII digits. int() alone would
    # accept "+9", " 9" and full-width digits such as "\uff10\uff19".
    if len(s) != 5 or s[2] != ":" or not all(ch in "0123456789" for ch in s[:2] + s[3:]):
        return None
    try:
        h = int(s[:2])
        m = int(s[3:])
    except ValueError:
        return None
    if h < 0 or h > 23 or m < 0 or m > 59:
        return None
    return h * 60 + m
