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


# ----- every path fails closed, as Go does -----

import json
from decimal import Decimal
from fractions import Fraction
from pathlib import Path

from ratify_protocol.types import Constraint, PolicyVerdict, VerifyOptions
from ratify_protocol.verify import verify_bundle
from ratify_protocol.wire import decode_delegation_cert, decode_proof_bundle, decode_session_token
from ratify_protocol.crypto import verify_session_token_e

FIXTURES = Path(__file__).resolve().parents[3] / "testvectors" / "v1"


def _fixture(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def test_verify_returns_policy_error_when_context_amount_has_no_canonical_form() -> None:
    fx = _fixture("happy_path_depth_1.json")
    bundle = decode_proof_bundle(json.dumps(fx["bundle"]))
    opts = VerifyOptions(
        required_scope=fx["expected"]["verify_options"]["required_scope"],
        now=fx["expected"]["verify_options"]["now"],
        context=VerifierContext(requested_amount=1e16, requested_currency="USD"),
        policy_verdict=PolicyVerdict(
            version=1, verdict_id="v", agent_id=bundle.agent_id, scope="meeting:attend", allow=True,
            context_hash=bytes(32), issued_at=0, valid_until=1, mac=bytes(32),
        ),
        policy_secret=bytes([7]) * 32,
    )
    got = verify_bundle(bundle, opts)
    assert not got.valid
    assert got.error_reason == (
        "policy_error: verifier context hash failed: canonicalizing verifier context: " + GO_MESSAGE
    )


def test_session_token_mac_check_fails_closed() -> None:
    fx = _fixture("session_token_valid.json")
    token = decode_session_token(json.dumps(fx["session_token"]["token"]))
    token.valid_until = 2**53
    err = verify_session_token_e(token, bytes([1]) * 32, 0)
    assert err is not None and err.startswith(
        "serializing session token for MAC check: canonical JSON: integer 9007199254740992 outside"
    )


def test_float_fields_sign_as_go_float64_whatever_the_python_type() -> None:
    def text(v: object) -> bytes:
        return canonical_json(Constraint(type="max_amount", max_amount=v, currency="USD").to_canonical_dict())

    assert {text(v) for v in (100, 100.0, Decimal("100"), Fraction(100))} == {
        b'{"currency":"USD","max_amount":100,"type":"max_amount"}'
    }
    assert {text(v) for v in (10**21, 1e21, Decimal("1e21"))} == {
        b'{"currency":"USD","max_amount":1e+21,"type":"max_amount"}'
    }
    for v in (10**16, 1e16, Decimal("1e16"), 2**53):
        with pytest.raises(ValueError, match="outside the safe-integer range"):
            text(v)
    with pytest.raises(ValueError, match="must be a number"):
        text("100")


def test_huge_python_int_is_refused_with_the_canonical_message() -> None:
    with pytest.raises(ValueError, match="^canonical JSON: integer .* outside the safe-integer range"):
        canonical_json({"n": 10**5000})


def test_wire_refuses_an_out_of_range_integer_spelling_as_go_does() -> None:
    raw = _fixture("constraint_max_amount_beyond_safe_integer_rejected.json")["cert_chain"][0]
    decode_delegation_cert(json.dumps(raw))  # 1e+16 decodes
    with pytest.raises(ValueError, match="^wire: integer 10000000000000000 outside the safe-integer range"):
        decode_delegation_cert(json.dumps(raw).replace("1e+16", "10000000000000000"))
