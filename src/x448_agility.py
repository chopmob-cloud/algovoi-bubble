# SPDX-License-Identifier: Apache-2.0
"""x448_agility.py — RFC 7748 X448 key agreement and hybrid publication for Bubble.

X448 is the standard elliptic-curve Diffie-Hellman function over Curve448
(RFC 7748 sections 5 and 6.2). This module wraps it with the same discipline
as the rest of Bubble:

- exact lengths are enforced (56-byte private scalar, 56-byte public key,
  56-byte shared secret);
- invalid encodings and small-order peer public keys are refused as a named
  error, never returned as an all-zero shared secret;
- the hybrid combiner mixes one X448 shared secret with one ML-KEM-768
  shared secret under HKDF-SHA256 with a caller-supplied transcript and
  suite label, using length-prefixed inputs so the two roles cannot collide;
- seeded key generation exists for conformance vectors only (Rule 3).

No live wiring is performed here and no new hardness assumption is claimed:
X448 and ML-KEM-768 are standard primitives, and the composition follows the
transcript-binding pattern already used in this edition.
"""

from __future__ import annotations

import os
import struct

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    from cryptography.hazmat.primitives.asymmetric.x448 import (
        X448PrivateKey,
        X448PublicKey,
    )
    _X448_AVAILABLE = True
except (ImportError, AttributeError):  # pragma: no cover - toolchain gate
    hashes = None  # type: ignore[assignment]
    HKDF = None  # type: ignore[assignment]
    X448PrivateKey = None  # type: ignore[assignment]
    X448PublicKey = None  # type: ignore[assignment]
    _X448_AVAILABLE = False

# I10 flag for downstream consumers.
X448_AVAILABLE = _X448_AVAILABLE

X448_PRIVATE_KEY_BYTES = 56
X448_PUBLIC_KEY_BYTES = 56
X448_SHARED_SECRET_BYTES = 56
MLKEM768_SHARED_SECRET_BYTES = 32
HYBRID_SHARED_SECRET_BYTES = 32

SUITE_ID = "bubble-x448-hybrid-v1"


class X448Error(Exception):
    """Base exception for X448 and hybrid-combiner failures."""


class X448Unavailable(X448Error):
    """Raised when the toolchain lacks X448/HKDF support (I10)."""


class X448ValidationError(X448Error):
    """Raised when a key, shared secret or transcript fails validation."""


def _require_available() -> None:
    if not _X448_AVAILABLE:
        raise X448Unavailable(
            "X448 is unavailable in this toolchain (cryptography lacks X448 or "
            "HKDF); refusing rather than degrading (I10)"
        )


def _as_bytes(value, name: str) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        try:
            return bytes(value)
        except (ValueError, BufferError) as exc:
            raise X448ValidationError(f"{name} must be bytes") from exc
    raise X448ValidationError(f"{name} must be bytes")


def _load_private(private_bytes):
    raw = _as_bytes(private_bytes, "X448 private key")
    if len(raw) != X448_PRIVATE_KEY_BYTES:
        raise X448ValidationError(
            f"X448 private key must be exactly {X448_PRIVATE_KEY_BYTES} bytes"
        )
    try:
        return X448PrivateKey.from_private_bytes(raw)
    except ValueError as exc:
        raise X448ValidationError("invalid X448 private key") from exc


def _load_public(public_bytes):
    raw = _as_bytes(public_bytes, "X448 public key")
    if len(raw) != X448_PUBLIC_KEY_BYTES:
        raise X448ValidationError(
            f"X448 public key must be exactly {X448_PUBLIC_KEY_BYTES} bytes"
        )
    try:
        return X448PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise X448ValidationError(
            "X448 peer public key is not a valid Curve448 point"
        ) from exc


def generate_keypair(seed=None) -> tuple[bytes, bytes]:
    """Return (private_bytes, public_bytes).

    With seed=None the private scalar comes from the OS CSPRNG. A supplied
    seed must be exactly 56 bytes and is used only for frozen conformance
    vectors (Rule 3).
    """
    _require_available()
    if seed is None:
        private = os.urandom(X448_PRIVATE_KEY_BYTES)
    else:
        private = _as_bytes(seed, "X448 seed")
        if len(private) != X448_PRIVATE_KEY_BYTES:
            raise X448ValidationError(
                f"X448 seed must be exactly {X448_PRIVATE_KEY_BYTES} bytes"
            )
    public = _load_private(private).public_key().public_bytes_raw()
    return private, public


def public_key_from_private(private_bytes) -> bytes:
    """Derive the 56-byte X448 public key for a private scalar."""
    _require_available()
    return _load_private(private_bytes).public_key().public_bytes_raw()


def exchange(private_bytes, peer_public_bytes) -> bytes:
    """Compute the 56-byte X448 shared secret.

    Refuses a malformed encoding and any all-zero result (small-order peer
    public key), without leaking extra information about the secret.
    """
    _require_available()
    private = _load_private(private_bytes)
    peer = _load_public(peer_public_bytes)
    try:
        shared = private.exchange(peer)
    except ValueError as exc:
        raise X448ValidationError(
            "X448 key agreement refused: invalid or small-order peer public key"
        ) from exc
    if not any(shared):
        raise X448ValidationError(
            "X448 shared secret is all-zero; small-order peer public key refused"
        )
    return shared


def _lp(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def hybrid_combine(x448_shared, mlkem_shared, *, transcript, suite=SUITE_ID) -> bytes:
    """Mix an X448 secret and an ML-KEM-768 secret into a 32-byte key.

    HKDF-SHA256, salt = transcript, info = "<suite> hybrid-kdf", input =
    length-prefix(X448 secret) || length-prefix(ML-KEM-768 secret). Both
    inputs are length-checked; the transcript must be non-empty and the
    suite a non-empty string, so both are bound into the derived key.
    """
    _require_available()
    x = _as_bytes(x448_shared, "X448 shared secret")
    if len(x) != X448_SHARED_SECRET_BYTES:
        raise X448ValidationError(
            f"X448 shared secret must be exactly {X448_SHARED_SECRET_BYTES} bytes"
        )
    m = _as_bytes(mlkem_shared, "ML-KEM-768 shared secret")
    if len(m) != MLKEM768_SHARED_SECRET_BYTES:
        raise X448ValidationError(
            f"ML-KEM-768 shared secret must be exactly "
            f"{MLKEM768_SHARED_SECRET_BYTES} bytes"
        )
    t = _as_bytes(transcript, "transcript")
    if len(t) == 0:
        raise X448ValidationError("transcript must not be empty")
    if not isinstance(suite, str) or not suite:
        raise X448ValidationError("suite must be a non-empty string")
    try:
        suite_info = (suite + " hybrid-kdf").encode("utf-8")
    except UnicodeEncodeError as exc:
        raise X448ValidationError("suite must be valid UTF-8") from exc
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=HYBRID_SHARED_SECRET_BYTES,
        salt=t,
        info=suite_info,
    )
    return hkdf.derive(_lp(x) + _lp(m))


def hybrid_exchange(
    private_bytes, peer_public_bytes, *, mlkem_shared, transcript, suite=SUITE_ID
) -> bytes:
    """X448 exchange followed by hybrid_combine in one step."""
    x448_shared = exchange(private_bytes, peer_public_bytes)
    return hybrid_combine(
        x448_shared, mlkem_shared, transcript=transcript, suite=suite
    )
