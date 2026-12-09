"""Named canonical-JSON hash profiles.

The portfolio's repositories hash JSON in three different ways (GAP-013).
Instead of silently changing any of them, which would invalidate hashes
that are already sealed, each way is registered here under a stable profile
id. Anything that stores a hash should also store the profile it was made
with, so the hash stays verifiable after the default moves on.

Profiles
--------
``weaver.c14n.v1``
    ``json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)``.
    What ``receipts.canonical_json`` has always produced. Receipts with
    ``receipt_version == "weaver.authority.receipt.v1"`` use it.

``zorel.ascii.v1``
    The same call with ``ensure_ascii=True`` (non-ASCII escaped as ``\\uXXXX``).
    zorel-kernel's sealed authorship receipt uses it.

``WX-CJSON-1``
    RFC 8785 restricted to objects, arrays, strings, integers within +-(2**53 - 1),
    booleans and null (no floats), from Weaver_Os
    ``weaver_contracts.canonical`` (combo 1870cef). ``parse_strict`` is the
    matching reader and is used at intake (R1 register CX-09). Same bytes as
    ``jcs.rfc8785`` on every value it accepts.

``jcs.rfc8785``
    The JSON Canonicalization Scheme, RFC 8785. **The profile for every new
    format** that must carry floats; prefer ``WX-CJSON-1`` for authority data. It is defined independently of Python, so other languages can
    reproduce its bytes. Keys are sorted by UTF-16 code units, and numbers use
    the ECMAScript shortest round-trip form.

For ASCII strings, BMP-only keys and integers, ``weaver.c14n.v1`` and
``jcs.rfc8785`` produce identical bytes. They differ on floats (Python writes
``1e-07`` and ``1.0``; JCS writes ``1e-7`` and ``1``) and on key order when keys
contain characters outside the BMP.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
from decimal import Decimal
from typing import Any, Callable

WEAVER_C14N_V1 = "weaver.c14n.v1"
ZOREL_ASCII_V1 = "zorel.ascii.v1"
JCS_RFC8785 = "jcs.rfc8785"
WX_CJSON_1 = "WX-CJSON-1"

#: Profile to use for any new hashed format.
DEFAULT_PROFILE = JCS_RFC8785

# Up to this magnitude every integer is exactly representable as a double.
_MAX_SAFE_INT = 2**53 - 1


class CanonicalizationError(ValueError):
    """Raised when a value cannot be canonicalized without losing meaning."""


# --- RFC 8785 ---------------------------------------------------------------


def _jcs_number(value: int | float) -> str:
    if isinstance(value, int):
        if abs(value) <= _MAX_SAFE_INT:
            return str(value)
        # JCS numbers are doubles. A larger integer is accepted only when its
        # decimal text is exactly what JCS prints for the nearest double, so
        # the text, and the value a reader parses, survive unchanged. Anything
        # else (2**53 + 1, 2**64) would come back as a different integer.
        try:
            text = _jcs_number(float(value))
        except OverflowError:
            text = None
        if text != str(value):
            raise CanonicalizationError(f"integer {value} would not survive a JCS round-trip; encode it as a string")
        return text
    if not math.isfinite(value):
        raise CanonicalizationError(f"{value!r} is not representable in JSON")
    if value == 0:
        return "0"  # also covers -0.0

    # repr() gives the shortest digit string that round-trips, the same
    # digits ECMAScript picks. Only the layout differs, so re-lay it out
    # with ECMAScript Number::toString rules.
    sign = "-" if value < 0 else ""
    _, digits_tuple, exponent = Decimal(repr(abs(value))).as_tuple()
    digits = "".join(map(str, digits_tuple)).rstrip("0") or "0"
    exponent += len("".join(map(str, digits_tuple))) - len(digits)
    k = len(digits)
    n = exponent + k  # value = 0.digits * 10**n

    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
        body = f"{mantissa}e{'+' if e > 0 else '-'}{abs(e)}"
    return sign + body


def _jcs_string(value: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("string contains a lone surrogate") from exc
    # With ensure_ascii=False, json.dumps escapes exactly what RFC 8785
    # requires: '"', '\\', the short forms \b \f \n \r \t, and other
    # control characters as lower-case \u00xx. Nothing else is escaped.
    return json.dumps(value, ensure_ascii=False)


def _utf16_key(key: str) -> bytes:
    return key.encode("utf-16-be", "surrogatepass")


def _jcs(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _jcs_number(value)
    if isinstance(value, str):
        return _jcs_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalizationError(f"object key {key!r} is not a string")
        items = sorted(value.items(), key=lambda item: _utf16_key(item[0]))
        return "{" + ",".join(_jcs_string(k) + ":" + _jcs(v) for k, v in items) + "}"
    raise CanonicalizationError(f"type {type(value).__name__} is not JSON")


# --- WX-CJSON-1 (ported from Weaver_Os weaver_contracts.canonical) ----------

WX_MAX_DEPTH = 256


def _wx_check(value: Any, depth: int = 0) -> None:
    if depth > WX_MAX_DEPTH:
        raise CanonicalizationError(f"value nested deeper than {WX_MAX_DEPTH} levels")
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value) > _MAX_SAFE_INT:
            raise CanonicalizationError(f"integer outside +-(2**53 - 1), the I-JSON exact-integer range: {value}")
        return
    if isinstance(value, float):
        raise CanonicalizationError("floats are not allowed in WX-CJSON-1")
    if isinstance(value, str):
        try:
            value.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise CanonicalizationError("string is not valid Unicode (lone surrogate)") from exc
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _wx_check(item, depth + 1)
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(f"object key {key!r} is not a string")
            _wx_check(key, depth + 1)
            _wx_check(item, depth + 1)
        return
    raise CanonicalizationError(f"type {type(value).__name__} is not JSON")


def _wx_cjson_1(value: Any) -> str:
    _wx_check(value)
    return _jcs(value)


def _reject_float(text: str) -> Any:
    raise CanonicalizationError(f"floats and exponents are not allowed: {text}")


def _reject_constant(text: str) -> Any:
    raise CanonicalizationError(f"non-finite constants are not allowed: {text}")


def _bounded_int(text: str) -> int:
    value = int(text)
    if abs(value) > _MAX_SAFE_INT:
        raise CanonicalizationError(f"integer outside +-(2**53 - 1), the I-JSON exact-integer range: {text}")
    return value


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise CanonicalizationError(f"duplicate object key: {key!r}")
        out[key] = value
    return out


def _check_nesting(text: str) -> None:
    depth, in_string, escaped = 0, False, False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            if depth > WX_MAX_DEPTH + 1:
                raise CanonicalizationError(f"nested deeper than {WX_MAX_DEPTH} levels")
        elif char in "]}":
            depth -= 1


def parse_strict(data: bytes) -> Any:
    """Read JSON bytes, refusing anything outside WX-CJSON-1 (intake reader)."""
    if not isinstance(data, (bytes, bytearray)):
        raise CanonicalizationError("parse_strict takes bytes")
    if data.startswith(b"\xef\xbb\xbf"):
        raise CanonicalizationError("byte-order mark is not allowed")
    try:
        text = bytes(data).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CanonicalizationError("input is not valid UTF-8") from exc
    _check_nesting(text)
    try:
        value = json.loads(text, object_pairs_hook=_unique_object, parse_float=_reject_float,
                           parse_int=_bounded_int, parse_constant=_reject_constant)
    except RecursionError as exc:
        raise CanonicalizationError("JSON nesting is too deep for the parser") from exc
    except json.JSONDecodeError as exc:
        raise CanonicalizationError(f"invalid JSON: {exc.msg}") from exc
    _wx_check(value)
    return value


# --- Registry ---------------------------------------------------------------


def _weaver_v1(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _zorel_ascii_v1(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


PROFILES: dict[str, Callable[[Any], str]] = {
    WEAVER_C14N_V1: _weaver_v1,
    ZOREL_ASCII_V1: _zorel_ascii_v1,
    JCS_RFC8785: _jcs,
    WX_CJSON_1: _wx_cjson_1,
}


def canonicalize(value: Any, profile: str = DEFAULT_PROFILE) -> str:
    try:
        serializer = PROFILES[profile]
    except KeyError:
        raise CanonicalizationError(f"unknown hash profile {profile!r}") from None
    return serializer(value)


def profiled_sha256(value: Any, profile: str = DEFAULT_PROFILE) -> str:
    return hashlib.sha256(canonicalize(value, profile).encode("utf-8")).hexdigest()


def verify_profiled_sha256(value: Any, expected: str, profile: str) -> bool:
    """Check a hash under the profile it was declared with. Fails closed."""
    try:
        actual = profiled_sha256(value, profile)
    except (CanonicalizationError, TypeError, ValueError):
        return False
    return hmac.compare_digest(actual, expected)
