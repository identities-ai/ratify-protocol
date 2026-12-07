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


# ----- integer fields, altitude omission, malformed input, chain hash -----

from ratify_protocol.crypto import (
    chain_hash,
    delegation_sign_bytes,
    issue_policy_verdict,
    session_token_sign_bytes,
    verify_delegation_signature_e,
)


def test_integer_fields_refuse_1e21_and_fractions_but_float_fields_carry_it() -> None:
    token = decode_session_token(json.dumps(_fixture("session_token_valid.json")["session_token"]["token"]))
    token.valid_until = 1e21
    with pytest.raises(ValueError, match=r"^canonical JSON: integer 1e\+21 outside the safe-integer range"):
        session_token_sign_bytes(token)
    token.valid_until = 1.5
    with pytest.raises(ValueError, match="expected an integer"):
        session_token_sign_bytes(token)
    with pytest.raises(ValueError, match=r"integer 1e\+21 outside"):
        issue_policy_verdict("v", "a", "s", True, bytes(32), 0, 1e21, bytes([1]) * 32)

    cert = decode_delegation_cert(json.dumps(_fixture("happy_path_depth_1.json")["cert_chain"][0]))
    cert.constraints = [Constraint(type="max_amount", max_amount=1e21, currency="USD")]
    assert b'"max_amount":1e+21,' in delegation_sign_bytes(cert)
    cert.expires_at = 1e21
    with pytest.raises(ValueError, match=r"integer 1e\+21 outside"):
        delegation_sign_bytes(cert)


def _bbox(min_alt: object) -> Constraint:
    return Constraint(type="geo_bbox", min_lat=0, max_lat=1, min_lon=0, max_lon=1, min_alt_m=min_alt, max_alt_m=0)


def test_altitude_omission_decided_on_binary64_values_as_go_does() -> None:
    texts = {canonical_json(_bbox(v).to_canonical_dict()) for v in (0.0, Decimal("1e-1000"), Fraction(1, 10**1000))}
    assert texts == {b'{"max_lat":1,"max_lon":1,"min_lat":0,"min_lon":0,"type":"geo_bbox"}'}


def test_malformed_constraint_fails_verification_without_raising() -> None:
    raw = _fixture("happy_path_depth_1.json")["cert_chain"][0]
    for bad in (_bbox(Decimal("sNaN")), Constraint(type="geo_polygon", points=[None])):
        cert = decode_delegation_cert(json.dumps(raw))
        cert.constraints = [bad]
        err = verify_delegation_signature_e(cert)
        assert err is not None and err.startswith("serializing delegation for verification: canonical JSON: ")


def test_chain_hash_names_the_cert_as_go_does() -> None:
    raw = _fixture("constraint_max_amount_beyond_safe_integer_rejected.json")
    chain = [decode_delegation_cert(json.dumps(c)) for c in raw["cert_chain"]]
    with pytest.raises(ValueError) as e:
        chain_hash(chain)
    assert str(e.value) == "cert 0: " + GO_MESSAGE


# ----- round 3: bundle hash fields, evaluation parity, polygon shape -----

from ratify_protocol.constraints import evaluate_constraints
from ratify_protocol.crypto import bundle_hash


def test_bundle_hash_checks_integer_fields_inside_gos_wrapper() -> None:
    bundle = decode_proof_bundle(json.dumps(_fixture("happy_path_depth_1.json")["bundle"]))
    bundle.challenge_at = 2**53
    with pytest.raises(ValueError) as e:
        bundle_hash(bundle)
    assert str(e.value) == "canonicalizing bundle for hash: canonical JSON: integer 9007199254740992 outside the safe-integer range [-(2^53-1), 2^53-1]"
    bundle.challenge_at = 0
    for bad in (1.5, 1e21):
        bundle.stream_seq = bad
        with pytest.raises(ValueError, match="^canonicalizing bundle for hash: canonical JSON: "):
            bundle_hash(bundle)
    bundle.stream_seq = 2**53 - 1
    assert len(bundle_hash(bundle)) == 32


def test_altitude_presence_agrees_between_bytes_and_evaluation() -> None:
    raw = _fixture("happy_path_depth_1.json")["cert_chain"][0]
    ctx = VerifierContext(current_lat=0.5, current_lon=0.5)
    results = set()
    for v in (0.0, Decimal("1e-1000"), Fraction(1, 10**1000)):
        cert = decode_delegation_cert(json.dumps(raw))
        cert.constraints = [_bbox(v)]
        results.add(evaluate_constraints(cert, ctx, 0))
    assert results == {None}


def test_polygon_points_must_be_pairs() -> None:
    for points in ([[1.0]], [[1.0, 2.0, 3.0]], 5):
        c = Constraint(type="geo_polygon", points=points)
        with pytest.raises(ValueError, match="constraint points"):
            c.to_canonical_dict()


def test_altitude_bounds_are_judged_as_their_binary64_values() -> None:
    raw = _fixture("happy_path_depth_1.json")["cert_chain"][0]
    cert = decode_delegation_cert(json.dumps(raw))
    c = _bbox(Decimal("1e-1000"))
    c.max_alt_m = 1
    cert.constraints = [c]
    # The signed bytes say [0, 1]; altitude 0 is inside, as Go judges it.
    assert evaluate_constraints(cert, VerifierContext(current_lat=0.5, current_lon=0.5, current_alt_m=0.0), 0) is None
