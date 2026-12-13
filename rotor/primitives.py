"""Cryptographic primitives for Rotor Protocol.

RESEARCH TOY -- DO NOT USE IN PRODUCTION. This module is a teaching
simulation of per-message key rotation built only from Python
standard-library ``hashlib``/``hmac`` primitives. The encrypt-then-MAC
construction below is a clearly labelled toy: it is **not** an audited
AEAD, has had no cryptanalysis, and must not be used to protect real
data. Real systems should use audited protocols (for example Signal's
Double Ratchet with X3DH/PQXDH) and reviewed libraries.

Construction (exactly as specified in CONTRACT.md):

- keystream blocks ``HMAC-SHA256(mk, b"rotor-enc" || counter)`` where
  ``counter`` is an 8-byte big-endian block counter starting at 0;
  ciphertext is plaintext XOR keystream.
- tag ``HMAC-SHA256(mk, b"rotor-mac" || header_bytes || ciphertext)``,
  verified with :func:`hmac.compare_digest` before any plaintext is
  released (encrypt-then-MAC).

Note the tag input concatenates header and ciphertext without a length
prefix; in this protocol the header is fixed-length (15 bytes, see
``rotor.session``), so the boundary is unambiguous in context. That is
one of several reasons this is a model, not a production AEAD.
"""

from __future__ import annotations

import hashlib
import hmac
import struct

__all__ = [
    "AuthenticationError",
    "RotorError",
    "TAG_BYTES",
    "constant_time_equal",
    "hkdf",
    "hkdf_expand",
    "hkdf_extract",
    "hmac_sha256",
    "toy_decrypt",
    "toy_encrypt",
]

_HASH_LEN = hashlib.sha256().digest_size  # 32
TAG_BYTES = _HASH_LEN
_COUNTER = struct.Struct(">Q")


class RotorError(Exception):
    """Base class for all Rotor Protocol errors."""


class AuthenticationError(RotorError):
    """Tag verification failed: tampered data or wrong key."""


def _require_bytes(name: str, value: object) -> bytes:
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    if not isinstance(value, bytes):
        raise TypeError(f"{name} must be bytes, got {type(value).__name__}")
    return value


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    """Return HMAC-SHA256(key, data) as 32 bytes."""
    key = _require_bytes("key", key)
    data = _require_bytes("data", data)
    return hmac.new(key, data, hashlib.sha256).digest()


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Constant-time comparison via ``hmac.compare_digest``."""
    return hmac.compare_digest(_require_bytes("a", a), _require_bytes("b", b))


def hkdf_extract(salt: bytes | None, ikm: bytes) -> bytes:
    """HKDF-SHA256 extract (RFC 5869 section 2.2).

    ``salt`` of ``None`` means a string of HashLen zeros, per the RFC.
    """
    ikm = _require_bytes("ikm", ikm)
    if salt is None:
        salt = b"\x00" * _HASH_LEN
    else:
        salt = _require_bytes("salt", salt)
    return hmac_sha256(salt, ikm)


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    """HKDF-SHA256 expand (RFC 5869 section 2.3)."""
    prk = _require_bytes("prk", prk)
    info = _require_bytes("info", info)
    if isinstance(length, bool) or not isinstance(length, int):
        raise TypeError("length must be an int")
    if length < 0 or length > 255 * _HASH_LEN:
        raise ValueError(f"length must be in [0, {255 * _HASH_LEN}], got {length}")
    if length == 0:
        return b""
    output = bytearray()
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac_sha256(prk, previous + info + bytes([counter]))
        output.extend(previous)
        counter += 1
    return bytes(output[:length])


def hkdf(
    ikm: bytes,
    *,
    salt: bytes | None = None,
    info: bytes = b"",
    length: int = 32,
) -> bytes:
    """HKDF-SHA256: extract then expand."""
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def _keystream(message_key: bytes, length: int) -> bytes:
    blocks = bytearray()
    counter = 0
    while len(blocks) < length:
        blocks.extend(hmac_sha256(message_key, b"rotor-enc" + _COUNTER.pack(counter)))
        counter += 1
    return bytes(blocks[:length])


def _xor(data: bytes, keystream: bytes) -> bytes:
    return bytes(d ^ k for d, k in zip(data, keystream))


def toy_encrypt(
    message_key: bytes, header_bytes: bytes, plaintext: bytes
) -> tuple[bytes, bytes]:
    """Toy encrypt-then-MAC. Returns ``(ciphertext, tag)``.

    RESEARCH TOY: not an audited AEAD. ``message_key`` must be unique
    per message (the ratchet guarantees this in the model); reusing a
    message key would reuse the keystream.
    """
    message_key = _require_bytes("message_key", message_key)
    header_bytes = _require_bytes("header_bytes", header_bytes)
    plaintext = _require_bytes("plaintext", plaintext)
    if not message_key:
        raise ValueError("message_key must not be empty")
    ciphertext = _xor(plaintext, _keystream(message_key, len(plaintext)))
    tag = hmac_sha256(message_key, b"rotor-mac" + header_bytes + ciphertext)
    return ciphertext, tag


def toy_decrypt(
    message_key: bytes, header_bytes: bytes, ciphertext: bytes, tag: bytes
) -> bytes:
    """Verify the tag (constant-time), then decrypt.

    Raises :class:`AuthenticationError` on any mismatch and releases
    no plaintext in that case. RESEARCH TOY: not an audited AEAD.
    """
    message_key = _require_bytes("message_key", message_key)
    header_bytes = _require_bytes("header_bytes", header_bytes)
    ciphertext = _require_bytes("ciphertext", ciphertext)
    tag = _require_bytes("tag", tag)
    if not message_key:
        raise ValueError("message_key must not be empty")
    expected = hmac_sha256(message_key, b"rotor-mac" + header_bytes + ciphertext)
    if not constant_time_equal(expected, tag):
        raise AuthenticationError("tag verification failed (tamper or wrong key)")
    return _xor(ciphertext, _keystream(message_key, len(ciphertext)))
