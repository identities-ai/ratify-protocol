"""v1 constraint evaluation must refuse unusable numeric context.

NaN compares false against every bound, so a check written as "deny if the
value exceeds the maximum" grants a NaN. The shared vectors pin the wire
behaviour; these tests cover what JSON vectors cannot carry: Python numeric
types (Decimal, Fraction, bool), non-numbers from untyped callers, and
constraints whose own parameters are not finite.
"""

from __future__ import annotations

import math
from decimal import Decimal
from fractions import Fraction

import pytest

from ratify_protocol.constraints import _evaluate_constraint
from ratify_protocol.types import Constraint, VerifierContext

NOW = 1_800_000_000
CIRCLE = Constraint(type="geo_circle", lat=6.25, lon=-75.56, radius_m=1000)
POLYGON = Constraint(
    type="geo_polygon",
    points=[[6.0, -76.0], [6.0, -75.5], [6.5, -75.5], [6.5, -76.0]],
)
AMOUNT = Constraint(type="max_amount", max_amount=100, currency="USD")
SPEED = Constraint(type="max_speed_mps", max_mps=10)

INVALID_LOCATION = (
    "invalid current location: latitude must be within [-90, 90] "
    "and longitude within [-180, 180]"
)


def ev(c: Constraint, ctx: VerifierContext) -> str | None:
    return _evaluate_constraint(c, "cert", ctx, NOW)


@pytest.mark.parametrize("num", [Decimal, Fraction, float])
def test_exact_numeric_types_evaluate_without_raising(num):
    # A Decimal location must be judged, not crash the trigonometry.
    inside = VerifierContext(current_lat=num("6.25"), current_lon=num("-75.56"))
    assert ev(CIRCLE, inside) is None
    assert ev(POLYGON, VerifierContext(current_lat=num("6.25"), current_lon=num("-75.75"))) is None
    assert ev(AMOUNT, VerifierContext(requested_amount=num("99.5"), requested_currency="USD")) is None
    over = ev(AMOUNT, VerifierContext(requested_amount=num("100.01"), requested_currency="USD"))
    assert over is not None and over.startswith("amount 100.01 USD exceeds")


@pytest.mark.parametrize(
    "bad", [Decimal("NaN"), Decimal("sNaN"), Decimal("Infinity"), True, "5", object()]
)
def test_unusable_amount_is_denied(bad):
    ctx = VerifierContext(requested_amount=bad, requested_currency="USD")
    assert ev(AMOUNT, ctx) == "invalid requested amount: must be a finite, non-negative number"


@pytest.mark.parametrize("lat", [math.nan, math.inf, Decimal("NaN"), True, "6.25", 90.0001, -366.25])
def test_unusable_location_is_denied(lat):
    ctx = VerifierContext(current_lat=lat, current_lon=-75.56)
    assert ev(CIRCLE, ctx) == INVALID_LOCATION
    assert ev(POLYGON, ctx) == INVALID_LOCATION


def test_negative_zero_is_a_valid_value():
    assert ev(SPEED, VerifierContext(current_speed_mps=-0.0)) is None
    assert ev(AMOUNT, VerifierContext(requested_amount=-0.0, requested_currency="USD")) is None


@pytest.mark.parametrize(
    "c",
    [
        Constraint(type="max_amount", max_amount=math.nan, currency="USD"),
        Constraint(type="max_speed_mps", max_mps=math.inf),
        Constraint(type="geo_circle", lat=6.25, lon=-75.56, radius_m=math.nan),
        Constraint(type="geo_polygon", points=[[6.0, -76.0], [math.nan, -75.5], [6.5, -75.5]]),
        Constraint(type="geo_bbox", min_lat=6.0, max_lat=6.5, min_lon=-76.0, max_lon=-75.5, max_alt_m=math.nan),
    ],
)
def test_non_finite_constraint_parameters_are_denied(c):
    ctx = VerifierContext(
        current_lat=6.25, current_lon=-75.56, current_alt_m=10,
        current_speed_mps=1, requested_amount=1, requested_currency="USD",
    )
    assert ev(c, ctx) == f"malformed {c.type}: parameters must be finite numbers"


def test_exact_types_are_evaluated_as_binary64():
    # Python evaluates the float the other SDKs would receive. 100 plus 1e-18
    # is 100.0 in binary64, so it passes a 100 cap in every SDK alike.
    ctx = VerifierContext(requested_amount=Decimal("100.000000000000000001"), requested_currency="USD")
    assert ev(AMOUNT, ctx) is None
    # A Fraction too large for a float is infinite in binary64: refused.
    huge = VerifierContext(requested_amount=Fraction(10**400), requested_currency="USD")
    assert ev(AMOUNT, huge) == "invalid requested amount: must be a finite, non-negative number"


def test_empty_currency_is_absent():
    ctx = VerifierContext(requested_amount=1, requested_currency="")
    assert ev(AMOUNT, ctx) == "constraint_unverifiable: no requested currency in context"


def test_negative_zero_constraint_values_sign_as_zero():
    from ratify_protocol.canonical import canonical_json

    c = {"lat": -0.0, "lon": -0.0, "radius_m": 10.0, "type": "geo_circle"}
    assert b"-0" not in canonical_json(c)


def test_max_rate_refuses_nan_and_non_numbers():
    # NaN compares false against the limit and would otherwise authorize.
    from decimal import Decimal as D

    rate = Constraint(type="max_rate", count=5, window_s=60)
    for bad in (float("nan"), D("NaN"), D("sNaN"), float("inf"), None, "3", True):
        ctx = VerifierContext(invocations_in_window=lambda _c, _w, v=bad: v)
        got = ev(rate, ctx)
        assert got == "constraint_unverifiable: rate counter returned an invalid count", (bad, got)
    ok = VerifierContext(invocations_in_window=lambda _c, _w: 4)
    assert ev(rate, ok) is None


def test_max_rate_prints_counts_like_the_other_sdks():
    rate = Constraint(type="max_rate", count=5, window_s=60)
    over = VerifierContext(invocations_in_window=lambda _c, _w: 5.0)
    assert ev(rate, over) == "rate limit exceeded: 5 invocations in last 60s (max 5)"
    neg = VerifierContext(invocations_in_window=lambda _c, _w: -1.5)
    assert ev(rate, neg) == "constraint_unverifiable: rate counter returned negative count -1.5"


def test_context_hash_reads_numbers_like_constraint_evaluation():
    from ratify_protocol.crypto import verifier_context_hash

    # Exact types hash as the binary64 value the other SDKs hold.
    assert verifier_context_hash(VerifierContext(current_speed_mps=Decimal("2.5"))) == verifier_context_hash(
        VerifierContext(current_speed_mps=2.5)
    )
    # Not numbers, or not finite: refused, never coerced or raised as another error.
    for bad in ("12.5", True, D_SNAN, float("nan"), 10**400):
        with pytest.raises(ValueError):
            verifier_context_hash(VerifierContext(current_speed_mps=bad))


def test_context_hash_presence_follows_go():
    from ratify_protocol.crypto import verifier_context_hash

    empty = verifier_context_hash(VerifierContext())
    # Latitude without longitude is no location; a currency without an amount is no amount.
    assert verifier_context_hash(VerifierContext(current_lat=12.5)) == empty
    assert verifier_context_hash(VerifierContext(requested_currency="USD")) == empty
    assert verifier_context_hash(VerifierContext(current_alt_m=30.0)) == empty


D_SNAN = Decimal("sNaN")


def test_max_rate_prints_large_counts_in_the_shared_number_form():
    # 10**18 + 128 is not exactly representable; every SDK prints the binary64 value.
    rate = Constraint(type="max_rate", count=5, window_s=60)
    ctx = VerifierContext(invocations_in_window=lambda _c, _w: 1000000000000000128)
    assert ev(rate, ctx) == "rate limit exceeded: 1000000000000000100 invocations in last 60s (max 5)"
