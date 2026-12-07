"""Canonical JSON may not carry an integer token beyond 2^53-1 (SPEC §6.2).

A whole-number float from 2^53 up to 1e21 prints as such a token, so Go
refuses to encode it. Python used to sign it (and wrote big ints with str()),
and a cert carrying one verified here but failed in Go. This pins the refusal.
"""

import pytest

from ratify_protocol.canonical import canonical_json
from ratify_protocol.crypto import verifier_context_hash
from ratify_protocol.types import VerifierContext

GO_MESSAGE = (
    "canonical JSON: integer 10000000000000000 outside the safe-integer range [-(2^53-1), 2^53-1]"
)


def test_safe_integer_bounds() -> None:
    assert canonical_json({"n": 2**53 - 1}) == b'{"n":9007199254740991}'
    assert canonical_json({"n": -(2**53 - 1)}) == b'{"n":-9007199254740991}'
    for n in (2**53, -(2**53), 10**16, 9007199254740992.0, 1e16, -1e16, 1e20):
        with pytest.raises(ValueError, match="outside the safe-integer range"):
            canonical_json({"n": n})


def test_exponent_and_fraction_forms_stay_allowed() -> None:
    assert canonical_json({"n": 1e21}) == b'{"n":1e+21}'
    assert canonical_json({"n": 1.5e300}) == b'{"n":1.5e+300}'
    assert canonical_json({"n": 1608882928643910.2}) == b'{"n":1608882928643910.2}'


def test_error_names_the_integer_as_go_does() -> None:
    with pytest.raises(ValueError) as e:
        canonical_json({"max_amount": 1e16})
    assert str(e.value) == GO_MESSAGE


def test_context_hash_refuses_amount_beyond_safe_integer_range() -> None:
    with pytest.raises(ValueError, match="safe-integer range"):
        verifier_context_hash(VerifierContext(requested_amount=1e16, requested_currency="USD"))
    verifier_context_hash(VerifierContext(requested_amount=float(2**53 - 1), requested_currency="USD"))
