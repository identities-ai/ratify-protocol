"""Canonical JSON serialization per Ratify Protocol SPEC §6.

Every implementation MUST produce byte-identical output for the same input
or signatures will not verify across languages.

Rules:
  - Object members in lex order (byte order on UTF-8), RECURSIVELY.
  - No whitespace between tokens. No trailing newline.
  - UTF-8 encoding.
  - Integers as shortest decimal (no leading zeros, no exponent).
  - bytes-type values encoded as base64-standard strings with padding.
  - '<', '>', '&' pass through unmodified (NO HTML escaping).
  - U+2028 / U+2029 escaped as \\u2028 / \\u2029 (matches Go behavior).
  - Minimum string escaping per RFC 8259.
"""
from __future__ import annotations

import base64
import decimal
import math
import numbers
from dataclasses import is_dataclass, fields
from typing import Any


class _JsonNull:
    """Sentinel for an explicit JSON null that MUST survive canonicalization.

    ``_encode_object`` drops Python ``None`` to match Go's ``omitempty`` for
    optional struct fields. But inside extension-constraint ``params``
    (SPEC §5.7.1) a JSON ``null`` is a real value carried in the signed bytes,
    not an absent field, so it must be emitted. Wrapping such values in this
    sentinel keeps the omitempty behavior for struct fields while preserving
    genuine nulls.
    """
    __slots__ = ()

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return "JSON_NULL"


JSON_NULL = _JsonNull()



def to_binary64(x: Any) -> float | None:
    """The binary64 value the other SDKs would hold for a Python number:
    int, float, Decimal and Fraction convert exactly as float() rounds them;
    a value too large becomes infinity and a signaling NaN becomes NaN, so
    callers refuse them instead of raising. bool and non-numbers (str, None)
    return None: they are not numbers, though float() would accept some."""
    if isinstance(x, bool) or not isinstance(x, (numbers.Real, decimal.Decimal)):
        return None
    try:
        return float(x)
    except OverflowError:
        return -math.inf if x < 0 else math.inf
    except (ValueError, decimal.InvalidOperation):  # Decimal("sNaN")
        return math.nan


def wrap_json_nulls(v: Any) -> Any:
    """Recursively replace ``None`` with :data:`JSON_NULL` inside a value so
    genuine JSON nulls survive canonical serialization. Returns a transient
    copy; the caller's original object is untouched."""
    if v is None:
        return JSON_NULL
    if isinstance(v, dict):
        return {k: wrap_json_nulls(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [wrap_json_nulls(x) for x in v]
    return v


_ESCAPE_MAP = {
    ord('"'): b'\\"',
    ord('\\'): b'\\\\',
    0x08: b'\\b',
    0x0c: b'\\f',
    0x0a: b'\\n',
    0x0d: b'\\r',
    0x09: b'\\t',
}


def canonical_json(value: Any) -> bytes:
    """Canonical JSON-encode a value. Returns UTF-8 bytes."""
    text = _encode(value)
    return text.encode("utf-8")


def _encode_float(v: float) -> str:
    """RFC 8785 number form (SPEC §6.1): ECMAScript Number::toString of the
    shortest round-trip digits, the form Go and TypeScript produce. repr()
    differs from it: repr(1e-05) is '1e-05' where the canonical form is
    '0.00001', so a cert carrying such a constraint value failed signature
    checks in the other SDKs. Negative zero is written as 0."""
    if math.isnan(v) or math.isinf(v):
        raise ValueError("canonical JSON: non-finite number")
    if v == 0:
        return "0"
    sign = "-" if v < 0 else ""
    # repr() gives the shortest digits that round-trip (with ECMAScript's
    # tie-breaking), as "123.456", "1e-05" or "1.5e+300". Read the digits
    # and exponent from that string directly: decimal arithmetic would
    # depend on the caller's decimal context.
    r = repr(abs(v))
    mantissa, _, exp_part = r.partition("e")
    exp10 = int(exp_part) if exp_part else 0
    int_part, _, frac_part = mantissa.partition(".")
    raw = int_part + frac_part
    exp10 -= len(frac_part)  # value = int(raw) x 10^exp10
    stripped = raw.lstrip("0")
    digits = stripped.rstrip("0")
    exp10 += len(stripped) - len(digits)
    k = len(digits)
    n = exp10 + k  # value = 0.<digits> x 10^n
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        mantissa = digits[0] + ("." + digits[1:] if k > 1 else "")
        out = mantissa + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + out


_MAX_SAFE_INTEGER = 2**53 - 1


def _check_safe_integer(token: str) -> str:
    """Canonical JSON may not carry an integer token beyond 2^53-1 (SPEC
    §6.2). A whole-number float from 2^53 up to 1e21 is written as such a
    token, so it is refused here as Go refuses it; 1e21 and above use an
    exponent and pass."""
    if not any(c in token for c in ".eE") and abs(int(token)) > _MAX_SAFE_INTEGER:
        raise ValueError(
            f"canonical JSON: integer {token} outside the safe-integer range [-(2^53-1), 2^53-1]"
        )
    return token


def _encode(v: Any) -> str:
    if v is None or isinstance(v, _JsonNull):
        return "null"
    if v is True:
        return "true"
    if v is False:
        return "false"
    if isinstance(v, int) and not isinstance(v, bool):
        if abs(v) > _MAX_SAFE_INTEGER:
            # str() itself refuses ints past Python's digit limit; report
            # those through the same canonical error.
            try:
                token = str(v)
            except ValueError:
                token = "with more digits than Python converts to text"
            raise ValueError(
                f"canonical JSON: integer {token} outside the safe-integer range [-(2^53-1), 2^53-1]"
            )
        return str(v)
    if isinstance(v, float):
        return _check_safe_integer(_encode_float(v))
    if isinstance(v, str):
        return _encode_string(v)
    if isinstance(v, (bytes, bytearray)):
        # Project convention: base64-standard encoding.
        return _encode_string(base64.b64encode(bytes(v)).decode("ascii"))
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(_encode(x) for x in v) + "]"
    if isinstance(v, dict):
        return _encode_object(v)
    if is_dataclass(v):
        return _encode_dataclass(v)
    raise TypeError(f"canonical_json: unsupported type {type(v).__name__}")


def _encode_object(obj: dict) -> str:
    keys = sorted(obj.keys())
    parts = []
    for k in keys:
        val = obj[k]
        if val is None:
            # Skip None values — matches Go's omitempty for optional fields
            continue
        parts.append(_encode_string(k) + ":" + _encode(val))
    return "{" + ",".join(parts) + "}"


def _encode_dataclass(obj: Any) -> str:
    """Serialize a dataclass as a JSON object.

    Uses the dataclass field *definition* order as the input set, then sorts
    by JSON key (field name) for canonical output. Omits fields whose value
    is None or, for list[str] scope-like fields, empty — to match Go's
    omitempty behavior on optional fields.
    """
    entries: dict[str, Any] = {}
    for f in fields(obj):
        val = getattr(obj, f.name)
        if val is None:
            continue
        # Convert nested bytes to the right shape; strings / lists pass through.
        entries[f.name] = val
    return _encode_object(entries)


def _encode_string(s: str) -> str:
    """Encode a string per Ratify canonical rules.

    No HTML escaping. U+2028/U+2029 escape as \\u2028/\\u2029. Control chars
    below U+0020 escape as \\u00XX. Standard RFC 8259 escapes for ", \\, etc.
    Everything else passes through.
    """
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if cp == 0x22:  # "
            out.append('\\"')
        elif cp == 0x5c:  # \
            out.append('\\\\')
        elif cp == 0x08:
            out.append('\\b')
        elif cp == 0x09:
            out.append('\\t')
        elif cp == 0x0a:
            out.append('\\n')
        elif cp == 0x0c:
            out.append('\\f')
        elif cp == 0x0d:
            out.append('\\r')
        elif cp < 0x20:
            out.append(f'\\u{cp:04x}')
        elif cp == 0x2028:
            out.append('\\u2028')
        elif cp == 0x2029:
            out.append('\\u2029')
        else:
            # Everything else passes through as UTF-8 (no HTML escape).
            out.append(ch)
    out.append('"')
    return "".join(out)


def base64_standard_encode(data: bytes) -> str:
    """Base64-standard encoding with padding (A-Za-z0-9+/=)."""
    return base64.b64encode(data).decode("ascii")


def base64_standard_decode(s: str) -> bytes:
    """Decode base64-standard (padded or unpadded)."""
    # Add padding if needed
    pad = (-len(s)) % 4
    if pad:
        s = s + "=" * pad
    return base64.b64decode(s)


def hex_encode(data: bytes) -> str:
    """Lowercase hex."""
    return data.hex()


def hex_decode(s: str) -> bytes:
    """Lower- or upper-case hex."""
    return bytes.fromhex(s)


def canonical_int(v: Any) -> Any:
    """An integer field of a signed object (a Go int64 field). A float field
    may carry 1e21, written 1e+21, but an integer field has no such form,
    and a fraction is no integer at all, so both raise ValueError (SPEC
    6.2). Python ints pass through; canonical_json checks their range."""
    if isinstance(v, int) and not isinstance(v, bool):
        return v
    if isinstance(v, float) and math.isfinite(v) and v.is_integer():
        if abs(v) <= _MAX_SAFE_INTEGER:
            return v
        raise ValueError(
            f"canonical JSON: integer {canonical_json(v).decode()} outside the "
            "safe-integer range [-(2^53-1), 2^53-1]"
        )
    raise ValueError(f"canonical JSON: expected an integer, got {v!r}")
