"""Optional ML-DSA-65 cross-check against pyca/cryptography (Protocol v1).

The v1 SDK signs and verifies ML-DSA-65 with pqcrypto. With
RATIFY_PYCA_MLDSA_CROSSCHECK=1, every pqcrypto call the test suite makes is
checked by pyca/cryptography as an independent second implementation:

- every verification must reach the same verdict in both;
- every signature made under a key generated in this run (by pqcrypto or
  by the native extra's seed derivation) must verify under pyca with the
  empty context v1 uses. Signatures under keys loaded from elsewhere are
  counted and reported; they reach pyca when the suite verifies them.

Any disagreement, an error inside the cross-check, a missing pyca
ML-DSA-65 backend, or a run that cross-checks nothing fails the session.
Without the variable this file changes nothing.
"""
from __future__ import annotations

import os

import pytest

ENABLED = os.environ.get("RATIFY_PYCA_MLDSA_CROSSCHECK") == "1"

_disagreements: list[str] = []
_counts = {"verify": 0, "sign": 0, "sign_untracked": 0}
_public_for_secret: dict[bytes, bytes] = {}


def _tracking_native_seed_keypair(native):
    """Registers keys the native extra derives from seeds."""

    def derive(ed_seed, ml_seed):
        ed_pub, ml_pub, ed_priv, ml_priv = native(ed_seed, ml_seed)
        _public_for_secret[bytes(ml_priv)] = bytes(ml_pub)
        return ed_pub, ml_pub, ed_priv, ml_priv

    return derive


def _pyca_verify(pub: bytes, msg: bytes, sig: bytes) -> bool | None:
    """pyca's verdict, or None (recorded as a failure) if the check itself errs."""
    try:
        return _pyca_verdict(pub, msg, sig)
    except Exception as e:  # never let the SDK's own handlers swallow it
        _disagreements.append(f"cross-check error: {type(e).__name__}: {e}")
        return None


def _pyca_verdict(pub: bytes, msg: bytes, sig: bytes) -> bool:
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

    def __getattr__(self, name):
        return getattr(self._real, name)

    def generate_keypair(self):
        pub, secret = self._real.generate_keypair()
        _public_for_secret[bytes(secret)] = bytes(pub)
        return pub, secret

    def sign(self, secret, msg):
        sig = self._real.sign(secret, msg)
        pub = _public_for_secret.get(bytes(secret))
        if pub is None:
            _counts["sign_untracked"] += 1
            return sig
        _counts["sign"] += 1
        if _pyca_verify(pub, bytes(msg), bytes(sig)) is False:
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
        if theirs is not None and ours != theirs:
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
    native = crypto._native_seed_keypair
    crypto.ml_dsa_65 = _CrossCheckedMLDSA65(real)
    if native is not None:
        crypto._native_seed_keypair = _tracking_native_seed_keypair(native)
    try:
        yield
    finally:
        crypto.ml_dsa_65 = real
        crypto._native_seed_keypair = native


def pytest_sessionfinish(session, exitstatus):
    if not ENABLED:
        return
    reporter = session.config.pluginmanager.get_plugin("terminalreporter")
    summary = (
        f"pyca ML-DSA-65 cross-check: {_counts['verify']} verifications, "
        f"{_counts['sign']} signatures ({_counts['sign_untracked']} more under keys "
        f"not generated in this run), {len(_disagreements)} disagreements"
    )
    if reporter is not None:
        reporter.write_line(summary)
        for line in _disagreements[:20]:
            reporter.write_line("  " + line)
    failed = _disagreements or _counts["verify"] == 0 or _counts["sign"] == 0
    if failed and session.exitstatus == 0:
        session.exitstatus = 1
