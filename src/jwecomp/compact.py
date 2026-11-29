"""JWE compact serialization decryption with a deterministic AEAD stand-in."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

_B64_CHARS = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)
_SEGMENTS = ("protected", "encrypted_key", "iv", "ciphertext", "tag")


def b64u_decode(value):
    """Decode unpadded base64url text."""
    if not isinstance(value, str):
        raise ValueError("invalid base64url value")
    if value and any(char not in _B64_CHARS for char in value):
        raise ValueError("invalid base64url value")
    if len(value) % 4 == 1:
        raise ValueError("invalid base64url value")
    padded = value + "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:  # noqa: BLE001 - normalised error type
        raise ValueError("invalid base64url value") from exc


def b64u_encode(raw):
    """Encode bytes as unpadded base64url text."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("invalid base64url input")
    return base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode("ascii")


def _no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate header parameter")
        result[key] = value
    return result


def split_compact(token):
    """Split a five part JWE compact serialization."""
    if not isinstance(token, str):
        raise ValueError("invalid JWE")
    parts = token.split(".")
    if len(parts) != 5:
        raise ValueError("invalid JWE")
    return dict(zip(_SEGMENTS, parts))


def decode_protected(protected_b64):
    """Decode and validate the protected header."""
    raw = b64u_decode(protected_b64)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid header encoding") from exc
    try:
        header = json.loads(text, object_pairs_hook=_no_duplicates)
    except ValueError as exc:
        raise ValueError("invalid header") from exc
    if not isinstance(header, dict):
        raise ValueError("invalid header")
    if header.get("alg") != "dir":
        raise ValueError("unsupported algorithm")
    if header.get("enc") != "A256GCM":
        raise ValueError("unsupported encryption algorithm")
    crit = header.get("crit", [])
    if not isinstance(crit, list) or not all(isinstance(item, str) for item in crit):
        raise ValueError("invalid crit header")
    if any(item != "exp" for item in crit):
        raise ValueError("unsupported critical parameter")
    exp = header.get("exp")
    if "exp" in header:
        if isinstance(exp, bool) or not isinstance(exp, int):
            raise ValueError("invalid exp header")
        if "exp" not in crit:
            raise ValueError("exp must be critical")
    return header


def _keystream(key, aad, length):
    output = b""
    counter = 0
    while len(output) < length:
        output += hashlib.sha256(
            key + aad + counter.to_bytes(4, "big")
        ).digest()
        counter += 1
    return output[:length]


def _tag(key, aad, iv, ciphertext):
    return hmac.new(key, aad + iv + ciphertext, hashlib.sha256).digest()[:16]


def decrypt(token, key, now=None):
    """Decrypt a compact JWE and return the plaintext bytes."""
    if not isinstance(key, (bytes, bytearray)):
        raise ValueError("invalid key")
    key_bytes = bytes(key)
    if len(key_bytes) != 32:
        raise ValueError("invalid key length")
    parts = split_compact(token)
    header = decode_protected(parts["protected"])
    encrypted_key = b64u_decode(parts["encrypted_key"])
    iv = b64u_decode(parts["iv"])
    ciphertext = b64u_decode(parts["ciphertext"])
    tag = b64u_decode(parts["tag"])
    if encrypted_key:
        raise ValueError("encrypted key must be empty for dir")
    if len(iv) != 12:
        raise ValueError("invalid initialization vector length")
    if len(tag) != 16:
        raise ValueError("invalid authentication tag length")
    exp = header.get("exp")
    if "exp" in header:
        if now is None:
            raise ValueError("exp requires an evaluation time")
        if isinstance(now, bool) or not isinstance(now, (int, float)):
            raise ValueError("invalid evaluation time")
        if now > exp:
            raise ValueError("token expired")
    aad = parts["protected"].encode("ascii")
    expected = _tag(key_bytes, aad, iv, ciphertext)
    if not hmac.compare_digest(tag, expected):
        raise ValueError("authentication failed")
    stream = _keystream(key_bytes, aad, len(ciphertext))
    return bytes(a ^ b for a, b in zip(ciphertext, stream))