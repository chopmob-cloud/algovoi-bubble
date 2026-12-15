# SPDX-License-Identifier: Apache-2.0
"""AlgoVoi Bubble — ML-KEM-768 Encapsulation/Decapsulation Binding.

Provides a thin, mutation-proven wrapper around cryptography's ML-KEM-768
primitives with the same discipline as sign_binding.py:

- Deterministic seed → keypair derivation for conformance vectors
- Input validation (ciphertext length, key types)
- Fail-closed decapsulation (any failure = refusal, no exceptions escape)
- I10 toolchain gate at import/construction time
- Mutation anchors for every security-relevant guard

This module is intentionally minimal: it only exposes what the WAF integration
needs (encapsulate, decapsulate, deterministic key derivation). The full
hybrid KEM flow (era_kdf.derive_era_key) remains in era_kdf.py.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Any

# I10 Gate: fail fast if ML-KEM-768 unavailable
try:
    from cryptography.hazmat.primitives.asymmetric.mlkem import (
        MLKEM768PrivateKey,
        MLKEM768PublicKey,
    )
    from cryptography.hazmat.primitives import serialization
    _MLKEM_AVAILABLE = True
except (ImportError, AttributeError):  # pragma: no cover - toolchain gate
    MLKEM768PrivateKey = None  # type: ignore[assignment,misc]
    MLKEM768PublicKey = None  # type: ignore[assignment,misc]
    serialization = None  # type: ignore[assignment,misc]
    _MLKEM_AVAILABLE = False

# Conformance constant: ML-KEM-768 ciphertext length (FIPS 203)
MLKEM768_CIPHERTEXT_LEN = 1088
MLKEM768_SHARED_SECRET_LEN = 32
MLKEM768_PUBLIC_KEY_LEN = 1184
MLKEM768_PRIVATE_KEY_LEN = 2400  # PKCS#8 DER typical; raw seed is 64 bytes

# I10 flag for downstream consumers
HYBRID_KEM_AVAILABLE = _MLKEM_AVAILABLE


class KemError(Exception):
    """Base exception for KEM binding failures. Always fail-closed."""
    pass


class KemUnavailableError(KemError):
    """Raised when ML-KEM-768 is not available in the toolchain (I10)."""
    pass


class KemValidationError(KemError):
    """Raised when input validation fails (wrong length, wrong type)."""
    pass


class KemDecapsulationError(KemError):
    """Raised when decapsulation fails (invalid ciphertext, wrong key)."""
    pass


@dataclass(frozen=True, slots=True)
class KemKeypair:
    """ML-KEM-768 keypair with deterministic seed derivation.

    The seed MUST be exactly 64 bytes (per FIPS 203 / cryptography requirement).
    Use derive_keypair_from_seed() for conformance-vector reproducibility.
    """
    private_key: Any  # MLKEM768PrivateKey
    public_key: Any   # MLKEM768PublicKey
    seed: bytes       # 64-byte seed used for derivation

    def public_key_raw(self) -> bytes:
        """Return raw public key bytes (1184 bytes, FIPS 203 encoding)."""
        if not _MLKEM_AVAILABLE:
            raise KemUnavailableError("ML-KEM-768 not available in toolchain")
        return self.public_key.public_bytes_raw()

    def private_key_raw(self) -> bytes:
        """Return raw private key seed (64 bytes)."""
        return self.seed

    def private_key_pkcs8(self) -> bytes:
        """Return PKCS#8 DER-encoded private key."""
        if not _MLKEM_AVAILABLE:
            raise KemUnavailableError("ML-KEM-768 not available in toolchain")
        return self.private_key.private_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )


def _require_kem_available() -> None:
    """I10 gate: refuse immediately if ML-KEM-768 unavailable."""
    if not _MLKEM_AVAILABLE:
        raise KemUnavailableError(
            "ML-KEM-768 not available: install cryptography>=49 with ML-KEM support"
        )


def derive_keypair_from_seed(seed: bytes) -> KemKeypair:
    """Derive an ML-KEM-768 keypair from a 64-byte seed.

    Deterministic: same seed → same keypair. Used for conformance vectors
    and reproducible key generation.

    Args:
        seed: Exactly 64 bytes of entropy.

    Returns:
        KemKeypair with private_key, public_key, and the original seed.

    Raises:
        KemUnavailableError: If ML-KEM-768 not available (I10).
        KemValidationError: If seed is not exactly 64 bytes.
    """
    _require_kem_available()

    if not isinstance(seed, (bytes, bytearray)):
        raise KemValidationError("seed must be bytes")
    if len(seed) != 64:
        raise KemValidationError(f"seed must be exactly 64 bytes (got {len(seed)})")

    private_key = MLKEM768PrivateKey.from_seed_bytes(seed)
    public_key = private_key.public_key()
    return KemKeypair(private_key=private_key, public_key=public_key, seed=bytes(seed))


def generate_keypair() -> KemKeypair:
    """Generate a fresh ML-KEM-768 keypair using OS entropy.

    Returns:
        KemKeypair with private_key, public_key, and the generated seed.

    Raises:
        KemUnavailableError: If ML-KEM-768 not available (I10).
    """
    _require_kem_available()
    seed = os.urandom(64)
    return derive_keypair_from_seed(seed)


def load_public_key(raw_public_key: bytes) -> Any:
    """Load an ML-KEM-768 public key from raw bytes.

    Args:
        raw_public_key: Exactly 1184 bytes (FIPS 203 encoding).

    Returns:
        MLKEM768PublicKey object.

    Raises:
        KemUnavailableError: If ML-KEM-768 not available (I10).
        KemValidationError: If key length is not 1184 bytes.
    """
    _require_kem_available()

    if not isinstance(raw_public_key, (bytes, bytearray)):
        raise KemValidationError("public key must be bytes")
    if len(raw_public_key) != MLKEM768_PUBLIC_KEY_LEN:
        raise KemValidationError(
            f"ML-KEM-768 public key must be exactly {MLKEM768_PUBLIC_KEY_LEN} bytes "
            f"(got {len(raw_public_key)})"
        )
    return MLKEM768PublicKey.from_public_bytes(raw_public_key)


def load_private_key(seed: bytes) -> Any:
    """Load an ML-KEM-768 private key from 64-byte seed.

    Args:
        seed: Exactly 64 bytes.

    Returns:
        MLKEM768PrivateKey object.

    Raises:
        KemUnavailableError: If ML-KEM-768 not available (I10).
        KemValidationError: If seed is not exactly 64 bytes.
    """
    _require_kem_available()

    if not isinstance(seed, (bytes, bytearray)):
        raise KemValidationError("private key seed must be bytes")
    if len(seed) != 64:
        raise KemValidationError(f"private key seed must be exactly 64 bytes (got {len(seed)})")
    return MLKEM768PrivateKey.from_seed_bytes(seed)


def encapsulate(public_key: Any) -> tuple[bytes, bytes]:
    """Encapsulate a shared secret to the given public key.

    Args:
        public_key: MLKEM768PublicKey object (from load_public_key or keypair.public_key).

    Returns:
        Tuple of (ciphertext, shared_secret), both bytes.
        - ciphertext: 1088 bytes (FIPS 203)
        - shared_secret: 32 bytes

    NOTE: cryptography's encapsulate() returns (shared_secret, ciphertext) - swapped
    from the FIPS 203 standard. This wrapper corrects the order.

    Raises:
        KemUnavailableError: If ML-KEM-768 not available (I10).
        KemValidationError: If public_key is not an MLKEM768PublicKey.
    """
    _require_kem_available()

    if not isinstance(public_key, MLKEM768PublicKey):
        raise KemValidationError("public_key must be an MLKEM768PublicKey object")

    # cryptography returns (shared_secret, ciphertext) - swapped from standard
    shared_secret, ciphertext = public_key.encapsulate()
    if len(ciphertext) != MLKEM768_CIPHERTEXT_LEN:
        raise KemError(f"encapsulation produced wrong ciphertext length: {len(ciphertext)}")
    if len(shared_secret) != MLKEM768_SHARED_SECRET_LEN:
        raise KemError(f"encapsulation produced wrong shared secret length: {len(shared_secret)}")
    return ciphertext, shared_secret


def decapsulate(private_key: Any, ciphertext: bytes) -> bytes:
    """Decapsulate a shared secret using the private key.

    Fail-closed: ANY failure (wrong length, invalid ciphertext, wrong key,
    library error) returns KemDecapsulationError. No exceptions escape.

    Args:
        private_key: MLKEM768PrivateKey object.
        ciphertext: Exactly 1088 bytes (FIPS 203).

    Returns:
        32-byte shared secret.

    Raises:
        KemUnavailableError: If ML-KEM-768 not available (I10).
        KemValidationError: If private_key is not MLKEM768PrivateKey or ciphertext wrong length.
        KemDecapsulationError: If decapsulation fails for any reason.
    """
    _require_kem_available()

    if not isinstance(private_key, MLKEM768PrivateKey):
        raise KemValidationError("private_key must be an MLKEM768PrivateKey object")

    if not isinstance(ciphertext, (bytes, bytearray)):
        raise KemValidationError("ciphertext must be bytes")
    if len(ciphertext) != MLKEM768_CIPHERTEXT_LEN:
        raise KemValidationError(
            f"ML-KEM-768 ciphertext must be exactly {MLKEM768_CIPHERTEXT_LEN} bytes "
            f"(got {len(ciphertext)})"
        )

    try:
        shared_secret = private_key.decapsulate(ciphertext)
    except Exception as exc:  # noqa: BLE001 - fail closed, any exception is a refusal
        raise KemDecapsulationError("decapsulation failed") from exc

    if len(shared_secret) != MLKEM768_SHARED_SECRET_LEN:
        # Defence in depth
        raise KemDecapsulationError("decapsulation produced wrong shared secret length")

    return shared_secret


def kem_fingerprint(public_key: Any) -> str:
    """Compute a stable fingerprint for an ML-KEM-768 public key.

    SHA-256 of raw public key bytes, hex-encoded, first 32 chars.
    Used for key identification in logs/audit without exposing full key.

    Args:
        public_key: MLKEM768PublicKey object.

    Returns:
        32-character hex string.
    """
    _require_kem_available()
    if not isinstance(public_key, MLKEM768PublicKey):
        raise KemValidationError("public_key must be an MLKEM768PublicKey object")
    raw = public_key.public_bytes_raw()
    return hashlib.sha256(raw).hexdigest()[:32]