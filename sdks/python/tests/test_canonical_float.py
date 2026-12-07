"""Constraint floats must be written in the RFC 8785 number form (SPEC §6.1),
the ECMAScript Number::toString form Go and TypeScript produce. If Python
writes a different string, every cert it signs with such a value fails
signature checks in the other SDKs."""

from __future__ import annotations

import math

import pytest

from ratify_protocol.canonical import _encode_float

# (value, ECMAScript String(value))
CASES = [
    (1e-5, "0.00001"),  # repr() gives 1e-05
    (1e-6, "0.000001"),
    (1e-7, "1e-7"),  # repr() gives 1e-07
    (-1e-7, "-1e-7"),
    (2.5e-7, "2.5e-7"),
    (123.456, "123.456"),
    (100.0, "100"),
    (1e15, "1000000000000000"),
    (1e20, "100000000000000000000"),
    (1e21, "1e+21"),  # str(int(1e21)) gives the digits
    (1.5e300, "1.5e+300"),
    (5e-324, "5e-324"),
    (-0.0, "0"),
    (1608882928643910.25, "1608882928643910.2"),  # tie: even last digit
]


@pytest.mark.parametrize("value,want", CASES)
def test_rfc8785_number_form(value, want):
    assert _encode_float(value) == want


@pytest.mark.parametrize("value", [math.nan, math.inf, -math.inf])
def test_non_finite_is_refused(value):
    with pytest.raises(ValueError):
        _encode_float(value)


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
def test_wire_decoder_refuses_non_json_number_literals(literal):
    # Python's json module accepts these by default; RFC 8259 and the other
    # SDKs do not, so a cert carrying one must be refused at decode.
    from ratify_protocol.wire import _parse

    with pytest.raises(ValueError, match="not a JSON number"):
        _parse('{"max_amount": %s}' % literal)


def test_independent_of_decimal_context():
    # Canonical bytes must not depend on what the caller set in the decimal
    # module's context.
    from decimal import localcontext

    with localcontext() as ctx:
        ctx.prec = 3
        assert _encode_float(1.23456789) == "1.23456789"
        assert _encode_float(1e-7) == "1e-7"
