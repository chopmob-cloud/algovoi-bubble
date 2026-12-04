import hashlib
import secrets
from typing import Dict, List


# --------------------------------------------------------------------------- #
# GF(2^8) arithmetic with AES polynomial 0x11b
# --------------------------------------------------------------------------- #

AES_POLY = 0x11B  # x^8 + x^4 + x^3 + x + 1


def _gf_mul(a: int, b: int) -> int:
    """Multiply two elements in GF(2^8) using the AES reduction polynomial."""
    res = 0
    while b:
        if b & 1:
            res ^= a
        a <<= 1
        if a & 0x100:
            a ^= AES_POLY
        b >>= 1
    return res & 0xFF


def _gf_pow(a: int, e: int) -> int:
    """Exponentiate a in GF(2^8)."""
    result = 1
    base = a & 0xFF
    while e:
        if e & 1:
            result = _gf_mul(result, base)
        base = _gf_mul(base, base)
        e >>= 1
    return result


def _gf_inv(a: int) -> int:
    """Multiplicative inverse in GF(2^8). 0 has no inverse."""
    if a == 0:
        raise ZeroDivisionError("inverse of 0 does not exist")
    # In a field of size 256, a^(254) == a^{-1}
    return _gf_pow(a, 254)


# --------------------------------------------------------------------------- #
# Shamir secret sharing (byte‑wise) over GF(2^8)
# --------------------------------------------------------------------------- #


def split(secret: bytes, n: int, k: int) -> Dict:
    """
    Split *secret* into *n* shards with threshold *k* using Shamir's scheme.
    Returns a dict with shards, commitments, n and k.
    """
    if not (1 <= k <= n <= 255):
        raise ValueError("invalid parameters: require 1 <= k <= n <= 255")
    secret_len = len(secret)

    # Generate random coefficients for each byte position.
    # coeffs_per_byte[i] = [a0, a1, ..., a_{k-1}] where a0 is the secret byte.
    coeffs_per_byte: List[List[int]] = []
    for b in secret:
        coeffs = [b] + [secrets.randbits(8) for _ in range(k - 1)]
        coeffs_per_byte.append(coeffs)

    shards: List[bytes] = []
    for x in range(1, n + 1):
        share = bytearray()
        share.append(x)  # first byte is the x‑coordinate
        for coeffs in coeffs_per_byte:
            # Evaluate polynomial at x using Horner's rule.
            y = coeffs[-1]
            for c in reversed(coeffs[:-1]):
                y = _gf_mul(y, x) ^ c
            share.append(y)
        shards.append(bytes(share))

    commitments = [shard_commitment(s) for s in shards]

    return {"shards": shards, "commitments": commitments, "n": n, "k": k}


def combine(shards: List[bytes], k: int) -> bytes:
    """
    Reconstruct the secret from at least *k* shards.
    Raises ValueError if fewer than k shards are supplied or if shards are malformed.
    """
    if len(shards) < k:
        raise ValueError(f"need at least {k} shards to reconstruct, got {len(shards)}")

    # Extract x‑coordinates and share payloads.
    xs: List[int] = []
    payloads: List[bytes] = []
    for shard in shards[:k]:
        if len(shard) < 2:
            raise ValueError("shard too short")
        x = shard[0]
        if x in xs:
            raise ValueError("duplicate x‑coordinate in provided shards")
        xs.append(x)
        payloads.append(shard[1:])

    share_len = len(payloads[0])
    if any(len(p) != share_len for p in payloads):
        raise ValueError("inconsistent shard sizes")

    secret_bytes = bytearray()
    for idx in range(share_len):
        # Gather the y‑values for this byte position.
        ys = [p[idx] for p in payloads]

        # Lagrange interpolation at x = 0.
        secret_byte = 0
        for i in range(k):
            xi = xs[i]
            yi = ys[i]

            # Compute numerator = product_{j != i} xj
            num = 1
            # Compute denominator = product_{j != i} (xi ^ xj)
            den = 1
            for j in range(k):
                if i == j:
                    continue
                xj = xs[j]
                num = _gf_mul(num, xj)
                den = _gf_mul(den, xi ^ xj)

            li = _gf_mul(num, _gf_inv(den))
            term = _gf_mul(yi, li)
            secret_byte ^= term
        secret_bytes.append(secret_byte)

    # The reconstructed private key must not outlive this call. CPython will not
    # zeroise it for us, so copy the result out and then overwrite the accumulator
    # in place. Truncating instead would leave the secret reachable in the freed
    # allocation; the length is preserved so the overwrite is observable.
    out = bytes(secret_bytes)
    for i in range(len(secret_bytes)):
        secret_bytes[i] = 0
    return out


def shard_commitment(shard: bytes) -> str:
    """Return the SHA‑256 hex digest of *shard*."""
    return hashlib.sha256(shard).hexdigest()


def verify_shard(shard: bytes, commitment: str) -> bool:
    """Check that *commitment* matches the SHA‑256 digest of *shard*."""
    return shard_commitment(shard) == commitment.lower()
