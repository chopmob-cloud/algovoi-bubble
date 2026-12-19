# SPDX-License-Identifier: Apache-2.0
"""era_kdf.py — executable model of charter v0.2 P1 / E3 (hybrid era KDF).

Era keys derive from HKDF-SHA256 over a caller-supplied secret, with info
binding FIVE fields: suite_id, era, habitat_digest, mlkem_ct_digest, purpose.
The ratchet walks one HKDF step per era and has no inverse: a later era key
cannot recover an earlier key. An earlier era key can derive every later era
key by repeated ratchet steps, and the root secret derives every era; protect
the root seed and every earlier key accordingly. This module performs no KEM
encapsulation or decapsulation itself.

Golden KAT vectors are published inside test_era_kdf.py (P5 seed): fixed
inputs, fixed expected outputs, so any drift in the derivation fails.

Sandbox reference model only; live key handling is outside the v1.0.0 scope.
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_LEN = 32
MAX_FIELD_LEN = 65536  # per-field input cap: bounds HKDF memory use
MAX_ERA = 1024  # era index ceiling (external re-review 2026-12-05, D2):
# a huge era must not be able to drive unbounded era-driven work; the
# ceiling mirrors MAX_FIELD_LEN and fails closed with ValueError.


def _b(x) -> bytes:
    """Strict coercion: str or bytes-like ONLY.

    External review (2026-12-05): the old fallback `bytes(x)` accepted any
    int, so era=3 produced a zero-filled buffer — a field-collision bypass
    and an unbounded-allocation DoS. ints/bools/floats are now rejected.
    """
    if isinstance(x, str):
        b = x.encode("utf-8")
    elif isinstance(x, (bytes, bytearray, memoryview)):
        b = bytes(x)
    else:
        raise TypeError(
            f"KDF info field must be str or bytes-like, got {type(x).__name__}")
    if len(b) > MAX_FIELD_LEN:
        raise ValueError(
            f"KDF info field too large: {len(b)} bytes (max {MAX_FIELD_LEN})")
    return b


def _check_era(era) -> None:
    if isinstance(era, bool) or not isinstance(era, int):
        raise TypeError(f"era must be an int, got {type(era).__name__}")
    if era < 0:
        raise ValueError(f"era must be non-negative, got {era}")
    if era > MAX_ERA:
        raise ValueError(f"era must be <= {MAX_ERA}, got {era}")


def _field(x) -> bytes:
    """Length-prefix one info field so field boundaries are unambiguous:
    two distinct 5-tuples can never produce the same HKDF info (Stage 3
    hardening — the v0 '|'-joined info allowed cross-field collisions
    such as (suite='a|b', habitat='c') == (suite='a', habitat='b|c'))."""
    b = _b(x)
    return len(b).to_bytes(4, "big") + b


def derive_era_key(secret: bytes, *, suite_id: str, era: int,
                   habitat_digest: bytes, mlkem_ct_digest: bytes,
                   purpose: str) -> bytes:
    """HKDF-Expand step. Every field is bound into info; flipping any one
    of them MUST change the output (E3 conformance)."""
    _check_era(era)
    if isinstance(habitat_digest, (str, bytes, bytearray, memoryview)) and len(habitat_digest) == 0:
        raise ValueError("habitat_digest must be non-empty")
    if isinstance(mlkem_ct_digest, (str, bytes, bytearray, memoryview)) and len(mlkem_ct_digest) == 0:
        raise ValueError("mlkem_ct_digest must be non-empty")
    info = b"".join(_field(f) for f in (
        suite_id,
        str(era),
        habitat_digest,
        mlkem_ct_digest,
        purpose,
    ))
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=None,
                info=info).derive(secret)


def ratchet_step(prev_key: bytes, era: int, purpose: str = "era") -> bytes:
    """One HKDF-SHA256 step per era. No inverse is exported: the module
    has no function that maps an era key back to its predecessor."""
    _check_era(era)
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=prev_key,
                info=_b(f"{purpose}:{era}")).derive(b"")


def era_key_chain(secret: bytes, eras: range, *, suite_id: str,
                  habitat_digest: bytes, mlkem_ct_digest: bytes,
                  purpose: str = "era") -> dict:
    """Deterministic chain: era n's salt is era n-1's key."""
    out = {}
    prev = None
    for era in eras:
        if prev is None:
            prev = derive_era_key(secret, suite_id=suite_id, era=era,
                                  habitat_digest=habitat_digest,
                                  mlkem_ct_digest=mlkem_ct_digest,
                                  purpose=purpose)
        else:
            prev = ratchet_step(prev, era, purpose)
        out[era] = prev
    return out


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()