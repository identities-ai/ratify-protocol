"""ed25519-acceptance.json (SPEC-v2 §2.2) through the typed statement
verifier, with the native verifier and with the pure-Python fallback, and
the signer-output rule for an in-process key (§2.2, §3.2 item 3)."""
from __future__ import annotations

import hashlib

import pytest

from ratify_protocol.v2 import _native, signing_v2
from ratify_protocol.v2 import protocol_v2 as pv2
from ratify_protocol.v2._testing import pure_python_verification
from ratify_protocol.v2.errors_v2 import V2Error
from ratify_protocol.v2.signing_v2 import V2SigningError, signing_message_v2, verify_v2_statement

from corpus import b64, load, pubkey, sig

CASES = load("ed25519-acceptance.json")["cases"]
L = 2**252 + 27742317777372353535851937790883648493
IDENTITY = b"\x01" + bytes(31)


def _check(case) -> None:
    signable = b64(case["signable_b64"])
    assert signing_message_v2(case["object_type_code"], signable) == b64(case["message_b64"])
    try:
        verify_v2_statement(case["object_type_code"], signable, sig(case["signature"]), pubkey(case["public_key"]))
    except V2Error as exc:
        assert not case["valid"], f"rejected a valid case: {exc}"
        assert exc.error_class == case["expected_error_class"]
        return
    assert case["valid"], "accepted an invalid case"


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_ed25519_acceptance_default_verifier(case):
    _check(case)


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_ed25519_acceptance_pure_python_verifier(case):
    with pure_python_verification():
        _check(case)


class _IdentityNonceKey:
    """Wraps a native signing key; its Ed25519 output has the identity as
    its nonce point R and S = k*a, the one RFC 8032 output §2.2 rejects."""

    def __init__(self, key, seed: bytes):
        self._key, self._seed = key, seed

    def public_key(self):
        return self._key.public_key()

    def _sign(self, message, context, **kw):
        _, ml_sig = self._key._sign(message, context, **kw)
        h = hashlib.sha512(self._seed).digest()
        a = bytearray(h[:32])
        a[0] &= 248
        a[31] &= 127
        a[31] |= 64
        ed_pub = bytes(self._key.public_key()[0])
        k = int.from_bytes(hashlib.sha512(IDENTITY + ed_pub + message).digest(), "little") % L
        return IDENTITY + (k * int.from_bytes(a, "little") % L).to_bytes(32, "little"), ml_sig


@pytest.mark.skipif(not _native.AVAILABLE, reason="ratify-protocol-native-v2 not installed")
def test_in_process_signing_fails_closed_on_identity_nonce(monkeypatch):
    from test_v2_conformance import OBJECTS, private_key

    priv = private_key("root")
    real = _native.signing_key
    monkeypatch.setattr(signing_v2._native, "signing_key", lambda ed, ml: _IdentityNonceKey(real(ed, ml), bytes(ed)))
    o = next(x for x in OBJECTS["objects"] if x["name"] == "delegation_root_to_intermediate")
    cert = pv2.decode_delegation_cert_v2(b64(o["wire_b64"]))
    with pytest.raises(V2SigningError) as info:
        pv2.sign_delegation_cert_v2(cert, priv)
    assert info.value.error_class == "invalid_signature"
