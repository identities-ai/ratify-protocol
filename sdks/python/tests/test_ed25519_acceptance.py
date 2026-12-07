"""Ed25519 acceptance (SPEC §8.1, §8.2.1): the signer-output rule and the
strict helper copy. The shared vectors run in test_conformance.py."""
from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from ratify_protocol import (
    KeyRotationStatement,
    crypto,
    generate_hybrid_keypair,
    issue_key_rotation_statement,
    sign_both,
    sign_challenge,
)

L = 2**252 + 27742317777372353535851937790883648493
IDENTITY = b"\x01" + bytes(31)
SRC = Path(__file__).resolve().parents[1] / "src" / "ratify_protocol"


def _identity_nonce_sign(seed: bytes, msg: bytes) -> bytes:
    """The output of RFC 8032 signing if its nonce scalar were 0 mod L: R is
    the identity and S = k*a, which satisfies the cofactorless equation."""
    h = hashlib.sha512(seed).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    pub = ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()
    k = int.from_bytes(hashlib.sha512(IDENTITY + pub + msg).digest(), "little") % L
    s = k * int.from_bytes(a, "little") % L
    return IDENTITY + s.to_bytes(32, "little")


def test_identity_nonce_output_passes_library_verify_and_fails_strict():
    seed = bytes([0xA1]) * 32
    pub = ed25519.Ed25519PrivateKey.from_private_bytes(seed).public_key()
    sig = _identity_nonce_sign(seed, b"identity nonce")
    pub.verify(sig, b"identity nonce")  # the construction satisfies the equation
    assert not crypto._ed25519_verify_strict(pub.public_bytes_raw(), b"identity nonce", sig)


def test_v1_signing_fails_closed_on_identity_nonce(monkeypatch):
    _, priv = generate_hybrid_keypair()
    monkeypatch.setattr(crypto, "_rfc8032_sign", _identity_nonce_sign)
    with pytest.raises(ValueError, match="acceptance algorithm"):
        sign_both(b"challenge bytes", priv)
    with pytest.raises(ValueError, match="acceptance algorithm"):
        sign_challenge(bytes(32), 1800000000, priv)


def test_v1_key_rotation_leaves_the_statement_unsigned_when_the_new_key_fails(monkeypatch):
    # The old-key signature must not be written while the new-key signature
    # is refused: the caller never holds a half-signed statement.
    old_pub, old_priv = generate_hybrid_keypair()
    new_pub, new_priv = generate_hybrid_keypair()
    stmt = KeyRotationStatement(
        version=1, old_id="old", old_pub_key=old_pub, new_id="new",
        new_pub_key=new_pub, rotated_at=1800000000, reason="routine",
    )
    library_sign = crypto._rfc8032_sign
    monkeypatch.setattr(
        crypto, "_rfc8032_sign",
        lambda seed, msg: (_identity_nonce_sign if seed == new_priv.ed25519 else library_sign)(seed, msg),
    )
    with pytest.raises(ValueError, match="acceptance algorithm"):
        issue_key_rotation_statement(stmt, old_priv, new_priv)
    assert stmt.signature_old.ed25519 == b"" and stmt.signature_old.ml_dsa_65 == b""
    assert stmt.signature_new.ed25519 == b"" and stmt.signature_new.ml_dsa_65 == b""


def test_v1_helper_is_a_copy_of_the_v2_helper():
    # v1 never imports v2, so the strict helper is copied; the code after the
    # module docstring must stay identical.
    def body(path: Path) -> str:
        text = path.read_text(encoding="utf-8")
        return text[text.index("from __future__"):]

    assert body(SRC / "_ed25519_strict.py") == body(SRC / "v2" / "_ed25519_strict.py")
