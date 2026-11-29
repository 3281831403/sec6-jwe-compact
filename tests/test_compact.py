"""Contract tests for compact JWE decryption."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json

import pytest

from jwecomp import b64u_decode, b64u_encode, decode_protected, decrypt, split_compact

KEY = bytes(range(32))
IV = bytes(range(12))
PLAINTEXT = b"attack at dawn"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _header(header) -> str:
    return _b64(json.dumps(header, separators=(",", ":")).encode("utf-8"))


def _keystream(key, aad, length):
    output = b""
    counter = 0
    while len(output) < length:
        output += hashlib.sha256(key + aad + counter.to_bytes(4, "big")).digest()
        counter += 1
    return output[:length]


def _token(header_b64, plaintext=PLAINTEXT, encrypted_key=b"", iv=IV, tag_len=16):
    aad = header_b64.encode("ascii")
    ciphertext = bytes(
        a ^ b for a, b in zip(plaintext, _keystream(KEY, aad, len(plaintext)))
    )
    tag = hmac.new(KEY, aad + iv + ciphertext, hashlib.sha256).digest()[:tag_len]
    return ".".join(
        [header_b64, _b64(encrypted_key), _b64(iv), _b64(ciphertext), _b64(tag)]
    )


# --- segment structure ---------------------------------------------------


@pytest.mark.parametrize("count", [0, 1, 2, 3, 4, 6, 7])
def test_wrong_segment_count_is_rejected(count: int) -> None:
    with pytest.raises(ValueError):
        split_compact(".".join(["a"] * count))


def test_five_segments_are_split() -> None:
    assert split_compact("a.b.c.d.e") == {
        "protected": "a",
        "encrypted_key": "b",
        "iv": "c",
        "ciphertext": "d",
        "tag": "e",
    }


def test_non_string_token_is_rejected() -> None:
    with pytest.raises(ValueError):
        split_compact(None)


# --- base64url encoding --------------------------------------------------


@pytest.mark.parametrize("value", ["a+b", "a/b", "a=", "a b", "ü", "a!", "abcde"])
def test_invalid_base64url_is_rejected(value: str) -> None:
    with pytest.raises(ValueError):
        b64u_decode(value)


def test_base64url_length_mod_four_one_is_rejected() -> None:
    with pytest.raises(ValueError):
        b64u_decode("AAAAA")


def test_empty_segment_decodes_to_empty_bytes() -> None:
    assert b64u_decode("") == b""


def test_base64url_roundtrip() -> None:
    for raw in (b"", b"\x00", b"\xff\xfe", bytes(range(256))):
        assert b64u_decode(b64u_encode(raw)) == raw
        assert "=" not in b64u_encode(raw)


# --- protected header ----------------------------------------------------


def test_valid_header_is_accepted() -> None:
    assert decode_protected(_header({"alg": "dir", "enc": "A256GCM"})) == {
        "alg": "dir",
        "enc": "A256GCM",
    }


@pytest.mark.parametrize(
    "raw",
    [
        b'["dir"]',
        b"not json",
        b'{"alg":"dir"}',
        b'{"enc":"A256GCM"}',
        b'{"alg":"none","enc":"A256GCM"}',
        b'{"alg":"dir","enc":"A128GCM"}',
        b'{"alg":"dir","alg":"dir","enc":"A256GCM"}',
        b'{"alg":"dir","enc":"A256GCM","crit":"exp"}',
        b'{"alg":"dir","enc":"A256GCM","crit":["iat"]}',
        b'{"alg":"dir","enc":"A256GCM","exp":"1"}',
        b'{"alg":"dir","enc":"A256GCM","exp":true}',
        b'{"alg":"dir","enc":"A256GCM","exp":1.5}',
        b'{"alg":"dir","enc":"A256GCM","exp":10}',
        b'{\xff}',
    ],
)
def test_invalid_header_is_rejected(raw: bytes) -> None:
    with pytest.raises(ValueError):
        decode_protected(_b64(raw))


def test_exp_with_crit_is_accepted() -> None:
    header = {"alg": "dir", "enc": "A256GCM", "crit": ["exp"], "exp": 100}
    assert decode_protected(_header(header)) == header


# --- decryption ----------------------------------------------------------


def test_decrypt_roundtrip() -> None:
    token = _token(_header({"alg": "dir", "enc": "A256GCM"}))
    assert decrypt(token, KEY) == PLAINTEXT


def test_decrypt_is_deterministic() -> None:
    token = _token(_header({"alg": "dir", "enc": "A256GCM"}))
    assert decrypt(token, KEY) == decrypt(token, KEY)


def test_swapped_protected_segment_fails_authentication() -> None:
    good = _token(_header({"alg": "dir", "enc": "A256GCM"}))
    parts = good.split(".")
    other = _header({"alg": "dir", "enc": "A256GCM", "kid": "x"})
    parts[0] = other
    with pytest.raises(ValueError):
        decrypt(".".join(parts), KEY)


def test_empty_plaintext_roundtrip() -> None:
    token = _token(_header({"alg": "dir", "enc": "A256GCM"}), plaintext=b"")
    assert decrypt(token, KEY) == b""


@pytest.mark.parametrize("tag_len", [0, 8, 15, 17, 32])
def test_wrong_tag_length_is_rejected(tag_len: int) -> None:
    token = _token(_header({"alg": "dir", "enc": "A256GCM"}), tag_len=tag_len)
    with pytest.raises(ValueError):
        decrypt(token, KEY)


@pytest.mark.parametrize("iv_len", [0, 8, 11, 13, 16])
def test_wrong_iv_length_is_rejected(iv_len: int) -> None:
    token = _token(_header({"alg": "dir", "enc": "A256GCM"}), iv=bytes(iv_len))
    with pytest.raises(ValueError):
        decrypt(token, KEY)


def test_non_empty_encrypted_key_is_rejected() -> None:
    token = _token(_header({"alg": "dir", "enc": "A256GCM"}), encrypted_key=b"key")
    with pytest.raises(ValueError):
        decrypt(token, KEY)


def test_tampered_ciphertext_fails_authentication() -> None:
    token = _token(_header({"alg": "dir", "enc": "A256GCM"}))
    parts = token.split(".")
    raw = bytearray(b64u_decode(parts[3]))
    raw[0] ^= 1
    parts[3] = _b64(bytes(raw))
    with pytest.raises(ValueError):
        decrypt(".".join(parts), KEY)


def test_wrong_key_fails_authentication() -> None:
    token = _token(_header({"alg": "dir", "enc": "A256GCM"}))
    with pytest.raises(ValueError):
        decrypt(token, bytes(range(1, 33)))


@pytest.mark.parametrize("key", [b"short", b"x" * 31, b"x" * 33, None])
def test_wrong_key_is_rejected(key) -> None:
    token = _token(_header({"alg": "dir", "enc": "A256GCM"}))
    with pytest.raises(ValueError):
        decrypt(token, key)


def test_six_segment_token_is_rejected_by_decrypt() -> None:
    token = _token(_header({"alg": "dir", "enc": "A256GCM"}))
    with pytest.raises(ValueError):
        decrypt(token + ".extra", KEY)


# --- expiry --------------------------------------------------------------


def _exp_token(exp: int) -> str:
    return _token(_header({"alg": "dir", "enc": "A256GCM", "crit": ["exp"], "exp": exp}))


def test_expired_token_is_rejected() -> None:
    with pytest.raises(ValueError):
        decrypt(_exp_token(100), KEY, now=101)


def test_future_token_is_accepted() -> None:
    assert decrypt(_exp_token(100), KEY, now=100) == PLAINTEXT
    assert decrypt(_exp_token(100), KEY, now=99) == PLAINTEXT


def test_exp_requires_evaluation_time() -> None:
    with pytest.raises(ValueError):
        decrypt(_exp_token(100), KEY)
