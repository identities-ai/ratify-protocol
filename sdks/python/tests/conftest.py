"""Optional ML-DSA-65 cross-check against pyca/cryptography (Protocol v1).

The v1 SDK signs and verifies ML-DSA-65 with pqcrypto. With
RATIFY_PYCA_MLDSA_CROSSCHECK=1, every pqcrypto call the test suite makes is
checked by pyca/cryptography as an independent second implementation:

- every verification must reach the same verdict in both;
- every signature made under a key generated in this run must verify
  under pyca with the empty context v1 uses.

Any disagreement, a missing pyca ML-DSA-65 backend, or a run that
cross-checks nothing fails the session. Without the variable this file
changes nothing.
"""
from __future__ import annotations

import os

import pytest

ENABLED = os.environ.get("RATIFY_PYCA_MLDSA_CROSSCHECK") == "1"

_disagreements: list[str] = []
_counts = {"verify": 0, "sign": 0}


def _pyca_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    try:
        key = MLDSA65PublicKey.from_public_bytes(pub)
    except ValueError:
        return False
    try:
        key.verify(sig, msg)
    except InvalidSignature:
        return False
    return True


class _CrossCheckedMLDSA65:
    """Wraps pqcrypto's ml_dsa_65 module and checks each call with pyca."""

    def __init__(self, real):
        self._real = real
        self._public_for_secret: dict[bytes, bytes] = {}

    def __getattr__(self, name):
        return getattr(self._real, name)

    def generate_keypair(self):
        pub, secret = self._real.generate_keypair()
        self._public_for_secret[bytes(secret)] = bytes(pub)
        return pub, secret

    def sign(self, secret, msg):
        sig = self._real.sign(secret, msg)
        pub = self._public_for_secret.get(bytes(secret))
        if pub is not None:
            _counts["sign"] += 1
            if not _pyca_verify(pub, bytes(msg), bytes(sig)):
                _disagreements.append(f"pyca rejects a pqcrypto signature over {len(msg)} bytes")
        return sig

    def verify(self, pub, msg, sig):
        error = None
        try:
            result = self._real.verify(pub, msg, sig)
            ours = bool(result)
        except Exception as e:  # the SDK treats a raise as a rejection
            error, ours = e, False
        theirs = _pyca_verify(bytes(pub), bytes(msg), bytes(sig))
        _counts["verify"] += 1
        if ours != theirs:
            _disagreements.append(
                f"verify verdicts differ: pqcrypto={ours} pyca={theirs} "
                f"(pub {len(pub)} bytes, msg {len(msg)} bytes, sig {len(sig)} bytes)"
            )
        if error is not None:
            raise error
        return result


@pytest.fixture(autouse=True, scope="session")
def _pyca_mldsa_crosscheck():
    if not ENABLED:
        yield
        return
    from cryptography.hazmat.backends.openssl.backend import backend

    if not backend.mldsa_supported():
        pytest.exit("RATIFY_PYCA_MLDSA_CROSSCHECK=1 but pyca/cryptography has no ML-DSA-65", returncode=1)
    from ratify_protocol import crypto

    real = crypto.ml_dsa_65
    crypto.ml_dsa_65 = _CrossCheckedMLDSA65(real)
    try:
        yield
    finally:
        crypto.ml_dsa_65 = real


def pytest_sessionfinish(session, exitstatus):
    if not ENABLED:
        return
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    summary = (
        f"pyca ML-DSA-65 cross-check: {_counts['verify']} verifications, "
        f"{_counts['sign']} signatures, {len(_disagreements)} disagreements"
    )
    if reporter is not None:
        reporter.write_line(summary)
        for line in _disagreements[:20]:
            reporter.write_line("  " + line)
    if _disagreements or _counts["verify"] == 0 or _counts["sign"] == 0:
        session.exitstatus = 1
