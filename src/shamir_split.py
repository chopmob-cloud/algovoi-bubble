# SPDX-License-Identifier: Apache-2.0
"""shamir_split.py — Shamir threshold secret sharing over GF(256).

Splits a secret into ``shares`` shards with reconstruction threshold
``threshold`` using byte-wise Shamir secret sharing over GF(2^8) with the
AES polynomial 0x11b. Every shard is a single byte x-coordinate (1..255)
followed by one y byte per secret byte. The secret is the polynomial value
at x = 0 and x = 0 is therefore reserved and refused in recombine.

Commitments are domain-separated SHA-256 digests of a shard. Plain Shamir
guarantees that fewer than ``threshold`` shards reveal nothing about the
secret, but it is a threshold, not a custody control: any ``threshold``
shards reconstruct the secret with or without commitments. Use
``combine_verified`` or check commitments to refuse tampered shards
before interpolation.

Limits (enforced): 1 <= threshold <= shares <= 255, shard x in 1..255 and
unique across every supplied shard, one common payload length, non-empty
secret.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

GF_POLY = 0x11B  # AES polynomial: x^8 + x^4 + x^3 + x + 1
MAX_SHARES = 255
COMMITMENT_DOMAIN = b"bubble-shamir-v1|"


class ShamirError(Exception):
    """Base exception for Shamir splitting and recombination failures."""


class ShamirValidationError(ShamirError):
    """Raised when parameters, shards or commitments fail validation."""


def _gf_mul(a: int, b: int) -> int:
    """Multiply two elements in GF(2^8) with the AES polynomial."""
    res = 0
    a &= 0xFF
    while b:
        if b & 1:
            res ^= a
        a <<= 1
        if a & 0x100:
            a ^= GF_POLY
        b >>= 1
    return res & 0xFF


def _gf_pow(a: int, exponent: int) -> int:
    """Exponentiate a in GF(2^8)."""
    result = 1
    base = a & 0xFF
    while exponent:
        if exponent & 1:
            result = _gf_mul(result, base)
        base = _gf_mul(base, base)
        exponent >>= 1
    return result


def _gf_inv(a: int) -> int:
    """Multiplicative inverse in GF(2^8); 0 has no inverse."""
    if a == 0:
        raise ZeroDivisionError("inverse of 0 does not exist")
    # For a field of size 256, a^254 == a^-1.
    return _gf_pow(a, 254)


def _require_int(value, name: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise ShamirValidationError(f"{name} must be an integer")
    return value


def _as_bytes(value, name: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise ShamirValidationError(f"{name} must be bytes")


def _parse_shards(shards, threshold):
    """Validate every supplied shard and return (raw_shards, xs, payloads)."""
    threshold = _require_int(threshold, "threshold")
    if threshold < 1 or threshold > MAX_SHARES:
        raise ShamirValidationError(
            f"threshold must be between 1 and {MAX_SHARES}"
        )
    if shards is None or isinstance(shards, (bytes, bytearray, memoryview, str)):
        raise ShamirValidationError("shards must be a sequence of shard byte strings")
    try:
        raw_list = list(shards)
    except TypeError as exc:
        raise ShamirValidationError("shards must be an iterable") from exc
    if len(raw_list) < threshold:
        raise ShamirValidationError(
            f"need at least {threshold} shards to reconstruct, got {len(raw_list)}"
        )
    if len(raw_list) > MAX_SHARES:
        raise ShamirValidationError(
            f"too many shards supplied: {len(raw_list)} > {MAX_SHARES}"
        )
    raws = []
    xs = []
    payloads = []
    seen = set()
    share_len = None
    for raw in raw_list:
        raw = _as_bytes(raw, "shard")
        if len(raw) < 2:
            raise ShamirValidationError("shard too short: expected x byte plus payload")
        x = raw[0]
        if x == 0:
            raise ShamirValidationError("shard x-coordinate 0 is reserved and refused")
        if x in seen:
            raise ShamirValidationError("duplicate x-coordinate in provided shards")
        seen.add(x)
        payload = raw[1:]
        if share_len is None:
            share_len = len(payload)
        elif len(payload) != share_len:
            raise ShamirValidationError("inconsistent shard sizes")
        raws.append(raw)
        xs.append(x)
        payloads.append(payload)
    return raws, xs, payloads


def _interpolate(xs, payloads) -> bytes:
    share_len = len(payloads[0])
    secret_bytes = bytearray()
    for idx in range(share_len):
        ys = [p[idx] for p in payloads]
        secret_byte = 0
        for i, xi in enumerate(xs):
            num = 1
            den = 1
            for j, xj in enumerate(xs):
                if i == j:
                    continue
                num = _gf_mul(num, xj)
                den = _gf_mul(den, xi ^ xj)
            li = _gf_mul(num, _gf_inv(den))
            secret_byte ^= _gf_mul(ys[i], li)
        secret_bytes.append(secret_byte)
    return bytes(secret_bytes)


def split(secret, *, threshold: int, shares: int) -> dict:
    """Shamir-split ``secret`` into ``shares`` shards with ``threshold``."""
    secret = _as_bytes(secret, "secret")
    if len(secret) == 0:
        raise ShamirValidationError("secret must not be empty")
    threshold = _require_int(threshold, "threshold")
    shares = _require_int(shares, "shares")
    if not (1 <= threshold <= shares <= MAX_SHARES):
        raise ShamirValidationError(
            f"invalid parameters: require 1 <= threshold <= shares <= {MAX_SHARES}"
        )

    # Degree-(threshold-1) polynomial per secret byte, constant term = byte.
    coeffs_per_byte = []
    for byte in secret:
        coeffs = [byte] + list(secrets.token_bytes(threshold - 1))
        coeffs_per_byte.append(coeffs)

    shards = []
    for x in range(1, shares + 1):
        shard = bytearray([x])
        for coeffs in coeffs_per_byte:
            y = coeffs[-1]
            for c in reversed(coeffs[:-1]):
                y = _gf_mul(y, x) ^ c
            shard.append(y)
        shards.append(bytes(shard))

    commitments = [commitment(shard) for shard in shards]
    return {
        "shards": shards,
        "commitments": commitments,
        "n": shares,
        "k": threshold,
        "version": 1,
    }


def combine(shards, *, threshold: int) -> bytes:
    """Reconstruct the secret from at least ``threshold`` shards."""
    _, xs, payloads = _parse_shards(shards, threshold)
    return _interpolate(xs, payloads)


def commitment(shard) -> str:
    """Return the domain-separated SHA-256 hex commitment for a shard."""
    raw = _as_bytes(shard, "shard")
    return hashlib.sha256(COMMITMENT_DOMAIN + raw).hexdigest()


def verify_commitment(shard, expected: str) -> bool:
    """Constant-time check that ``expected`` matches the shard commitment."""
    if not isinstance(expected, str):
        return False
    return hmac.compare_digest(commitment(shard), expected.lower())


def combine_verified(shards, *, threshold: int, commitments) -> bytes:
    """Refuse any shard whose commitment does not match, then reconstruct.

    ``commitments`` is the list returned by ``split``; shard x-coordinate i
    is checked against ``commitments[i - 1]``, so a mismatch in either the
    shard content or its position is refused before interpolation.
    """
    raws, xs, payloads = _parse_shards(shards, threshold)
    if commitments is None or isinstance(commitments, (bytes, bytearray, str)):
        raise ShamirValidationError("commitments must be a sequence of hex digests")
    try:
        commitment_list = list(commitments)
    except TypeError as exc:
        raise ShamirValidationError("commitments must be iterable") from exc
    if len(commitment_list) == 0:
        raise ShamirValidationError("commitments must not be empty")
    for raw, x in zip(raws, xs):
        if x > len(commitment_list):
            raise ShamirValidationError(
                f"shard {x} has no matching commitment at index {x - 1}"
            )
        expected = commitment_list[x - 1]
        if not isinstance(expected, str) or not hmac.compare_digest(
            commitment(raw), expected.lower()
        ):
            raise ShamirValidationError(f"commitment mismatch for shard {x}")
    return _interpolate(xs, payloads)
