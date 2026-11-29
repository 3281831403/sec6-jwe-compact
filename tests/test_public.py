"""Public contract tests for JWE compact decryption."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from jwecomp import decode_protected, split_compact

KEY = bytes(range(32))
IV = bytes(range(12))


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _header(header):
    return _b64(json.dumps(header, separators=(",", ":")).encode("utf-8"))


def _keystream(key, aad, length):
    output = b""
    counter = 0
    while len(output) < length:
        output += hashlib.sha256(key + aad + counter.to_bytes(4, "big")).digest()
        counter += 1
    return output[:length]


def _token(header_b64, plaintext, encrypted_key=b"", tag_len=16):
    aad = header_b64.encode("ascii")
    ciphertext = bytes(
        a ^ b for a, b in zip(plaintext, _keystream(KEY, aad, len(plaintext)))
    )
    tag = hmac.new(KEY, aad + IV + ciphertext, hashlib.sha256).digest()[:tag_len]
    return ".".join(
        [header_b64, _b64(encrypted_key), _b64(IV), _b64(ciphertext), _b64(tag)]
    )


def test_six_segments_are_rejected() -> None:
    with pytest.raises(ValueError):
        split_compact("a.b.c.d.e.f")


def test_duplicate_header_parameter_is_rejected() -> None:
    duplicated = _b64(b'{"alg":"dir","alg":"dir","enc":"A256GCM"}')
    with pytest.raises(ValueError):
        decode_protected(duplicated)


def test_header_must_be_a_json_object() -> None:
    with pytest.raises(ValueError):
        decode_protected(_b64(b'["dir"]'))


def test_unsupported_algorithm_is_rejected() -> None:
    with pytest.raises(ValueError):
        decode_protected(_header({"alg": "none", "enc": "A256GCM"}))


def test_unsupported_encryption_algorithm_is_rejected() -> None:
    with pytest.raises(ValueError):
        decode_protected(_header({"alg": "dir", "enc": "A128GCM"}))