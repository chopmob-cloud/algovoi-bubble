# SPDX-License-Identifier: Apache-2.0
"""bubble_hsm.py — provider-agnostic HSM adapter interface for Bubble.

This module is the boundary between Bubble and a key-custody device or
service (PKCS#11 token, network HSM, cloud KMS/HSM).  It implements no
cryptography and holds no keys: it defines the minimal operation set a
provider must expose so that Bubble's signing code can delegate private-key
use without ever handling private-key bytes.

The contract is deliberately small:

* the HSM generates or already holds the key; private material is never
  returned, imported or exported through this interface;
* a key is addressed by an opaque ``key_id`` (a PKCS#11 label, a KMS key
  ARN/ID, a handle); ``public_key()`` is the only way to learn key material;
* ``capabilities()`` is the source of truth for which algorithms the
  provider can actually serve right now, so a caller refuses at bind time
  instead of degrading silently later;
* an unsupported algorithm, operation or key is a named refusal
  (``UnsupportedAlgorithm``, ``UnsupportedOperation``, ``KeyNotFound``),
  never a software fallback.

Canonical algorithm identifiers and wire encodings
--------------------------------------------------

``ed25519``
    Public key: 32 raw bytes (RFC 8032).  Signature: 64 raw bytes over the
    message as supplied (Ed25519 is a pure signature scheme; do not prehash).

``ecdsa-p256-sha256``
    Public key: 65-byte uncompressed SEC1 point ``0x04 || X || Y`` on
    NIST P-256.  Signature: ASN.1 DER ``ECDSA-Sig-Value`` over
    ``SHA-256(message)`` — the encoding ``cryptography`` and Bubble's
    existing verifiers expect.

``ml-dsa-65``
    Public key: 1952 raw bytes (FIPS 204).  Signature: 3309 raw bytes over
    the message as supplied (pure ML-DSA-65, empty context).

A provider may implement additional algorithm identifiers (vendor schemes,
ML-KEM decapsulation, etc.), but Bubble only names the constants above and
treats an unknown identifier as ``UnsupportedAlgorithm``.

Provider obligations
--------------------

1. ``capabilities()`` lists only algorithms the provider can sign with
   using the keys it holds.  A provider that advertises an algorithm and
   then raises at signing time violates the contract.
2. ``sign()`` uses the key's declared algorithm; the caller passes the
   exact bytes to be signed and does not select primitives per call.
3. ``verify()`` may be inherited (it verifies against ``public_key()`` via
   ``cryptography``); a provider that can verify in hardware may override
   it, but must return ``False`` for any invalid or malformed signature.
4. ``generate_key()`` and ``destroy_key()`` are optional (cloud KMS
   providers commonly cannot destroy keys); the base class refuses with
   ``UnsupportedOperation`` rather than pretending.
5. ``close()`` releases sessions/handles.  The provider is a context
   manager; use after ``close()`` raises ``HsmError``.
"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass

__all__ = [
    "ED25519",
    "ECDSA_P256_SHA256",
    "ML_DSA_65",
    "SIGNING_ALGORITHMS",
    "HsmError",
    "HsmUnavailable",
    "UnsupportedAlgorithm",
    "UnsupportedOperation",
    "KeyNotFound",
    "KeyExists",
    "KeySpec",
    "KeyInfo",
    "HsmProvider",
    "HsmPublicKey",
    "HsmKey",
    "check_key_id",
    "load_public_key",
    "verify_with_public_key",
]

ED25519 = "ed25519"
ECDSA_P256_SHA256 = "ecdsa-p256-sha256"
ML_DSA_65 = "ml-dsa-65"

#: Bubble's canonical signing algorithms.  A provider's ``capabilities()``
#: is a subset of the algorithms it can serve from the keys it holds.
SIGNING_ALGORITHMS = frozenset({ED25519, ECDSA_P256_SHA256, ML_DSA_65})

_ALGORITHM_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_KNOWN_PUBLIC_KEY_LENGTHS = {
    ED25519: 32,
    ECDSA_P256_SHA256: 65,
    ML_DSA_65: 1952,
}


class HsmError(Exception):
    """Base class for adapter refusals.  Fail closed, never degrade."""


class HsmUnavailable(HsmError):
    """The provider, device, token or backend library cannot be opened."""


class UnsupportedAlgorithm(HsmError):
    """The provider cannot serve the requested algorithm."""


class UnsupportedOperation(HsmError):
    """The provider does not support the requested operation."""


class KeyNotFound(HsmError):
    """No key with that id exists on the provider."""


class KeyExists(HsmError):
    """A key with that id already exists on the provider."""


def _check_algorithm_name(algorithm: object) -> str:
    if not isinstance(algorithm, str) or not _ALGORITHM_TOKEN.match(algorithm):
        raise ValueError(
            "algorithm must be a token: [A-Za-z0-9][A-Za-z0-9._-]{0,63}")
    return algorithm


def check_key_id(key_id: object) -> str:
    """Validate an opaque key id: non-empty ``str`` with no NUL byte."""
    if not isinstance(key_id, str) or not key_id or "\x00" in key_id:
        raise ValueError("key_id must be a non-empty string without NUL bytes")
    return key_id


def _check_label(label: object) -> str:
    if not isinstance(label, str) or not label or "\x00" in label:
        raise ValueError("label must be a non-empty string without NUL bytes")
    return label


@dataclass(frozen=True)
class KeySpec:
    """What to generate: algorithm + provider-side label.

    There is no ``extractable`` flag: private material is never exportable
    through this interface, so there is no legitimate reason to ask.
    """

    algorithm: str
    label: str

    def __post_init__(self) -> None:
        _check_algorithm_name(self.algorithm)
        _check_label(self.label)


@dataclass(frozen=True)
class KeyInfo:
    """Public description of one HSM-held key.

    ``public_key`` is in the canonical encoding for ``algorithm`` (see the
    module docstring).  No private-key field exists, by design.
    """

    key_id: str
    algorithm: str
    public_key: bytes
    label: str | None = None

    def __post_init__(self) -> None:
        check_key_id(self.key_id)
        _check_algorithm_name(self.algorithm)
        if not isinstance(self.public_key, (bytes, bytearray, memoryview)):
            raise TypeError("public_key must be bytes-like")
        raw = bytes(self.public_key)
        if not raw:
            raise ValueError("public_key must be non-empty")
        expected = _KNOWN_PUBLIC_KEY_LENGTHS.get(self.algorithm)
        if expected is not None and len(raw) != expected:
            raise ValueError(
                f"{self.algorithm} public key must be {expected} bytes, "
                f"got {len(raw)}")
        if self.algorithm == ECDSA_P256_SHA256 and raw[0] != 0x04:
            raise ValueError(
                "ecdsa-p256-sha256 public key must be an uncompressed SEC1 "
                "point (leading 0x04)")
        if self.label is not None:
            _check_label(self.label)
        object.__setattr__(self, "public_key", raw)


def load_public_key(algorithm: str, public_key: bytes):
    """Return a ``cryptography`` public-key object for ``algorithm``.

    Raises ``UnsupportedAlgorithm`` for an algorithm this build of
    ``cryptography`` cannot load, and ``HsmError`` for malformed key bytes.
    """
    _check_algorithm_name(algorithm)
    if not isinstance(public_key, (bytes, bytearray, memoryview)):
        raise TypeError("public_key must be bytes-like")
    raw = bytes(public_key)
    try:
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey,
        )
    except ImportError as exc:  # pragma: no cover - base dependency missing
        raise HsmUnavailable(
            "cryptography is required to load HSM public keys") from exc

    try:
        if algorithm == ED25519:
            return Ed25519PublicKey.from_public_bytes(raw)
        if algorithm == ECDSA_P256_SHA256:
            return ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), raw)
        if algorithm == ML_DSA_65:
            try:
                from cryptography.hazmat.primitives.asymmetric import mldsa
            except ImportError as exc:
                raise UnsupportedAlgorithm(
                    "ml-dsa-65 is unavailable in this cryptography build"
                ) from exc
            return mldsa.MLDSA65PublicKey.from_public_bytes(raw)
    except ValueError as exc:
        raise HsmError(f"invalid public key for {algorithm}") from exc
    raise UnsupportedAlgorithm(f"no public-key loader for {algorithm!r}")


def verify_with_public_key(algorithm: str, public_key: bytes,
                           message: bytes, signature: bytes) -> bool:
    """Verify a signature against a raw public key and canonical algorithm.

    Returns ``False`` for an invalid, malformed or wrongly typed signature;
    raises ``UnsupportedAlgorithm`` when the algorithm itself cannot be
    served (a capability gap must be loud, not a verification failure).
    """
    if not isinstance(message, (bytes, bytearray, memoryview)):
        return False
    if not isinstance(signature, (bytes, bytearray, memoryview)):
        return False
    key = load_public_key(algorithm, public_key)
    sig = bytes(signature)
    msg = bytes(message)
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
    except ImportError as exc:  # pragma: no cover
        raise HsmUnavailable("cryptography is required to verify") from exc
    try:
        if algorithm == ECDSA_P256_SHA256:
            key.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
        else:
            key.verify(sig, msg)
    except InvalidSignature:
        return False
    except (ValueError, TypeError):
        # Malformed DER, wrong signature length, etc.: invalid, not a crash.
        return False
    return True


class HsmProvider(ABC):
    """Minimal provider contract for HSM-backed private-key operations.

    Required surface: ``capabilities()``, ``public_key()`` and ``sign()``.
    ``verify()`` has a correct default (local verification with the
    provider's public key); ``generate_key()`` and ``destroy_key()`` are
    optional and refuse with ``UnsupportedOperation`` unless implemented.
    """

    @abstractmethod
    def capabilities(self) -> frozenset[str]:
        """Algorithms this provider can sign with from keys it holds now."""

    @abstractmethod
    def public_key(self, key_id: str) -> KeyInfo:
        """Return the public key and algorithm for ``key_id``."""

    @abstractmethod
    def sign(self, key_id: str, message: bytes) -> bytes:
        """Sign ``message`` with the HSM-held key ``key_id``.

        ``message`` is the exact byte string to sign in the algorithm's
        canonical scheme; the provider never returns private material.
        """

    def verify(self, key_id: str, message: bytes, signature: bytes) -> bool:
        """Verify ``signature`` over ``message`` using ``key_id``'s public key."""
        info = self.public_key(key_id)
        return verify_with_public_key(
            info.algorithm, info.public_key, message, signature)

    def supports(self, algorithm: str) -> bool:
        """True iff ``algorithm`` is in the provider's current capabilities."""
        _check_algorithm_name(algorithm)
        return algorithm in self.capabilities()

    def generate_key(self, spec: KeySpec) -> KeyInfo:
        """Create a non-extractable key pair, or refuse.

        Providers that cannot generate keys (typical for cloud KMS, where
        keys are pre-provisioned) inherit this refusal.
        """
        raise UnsupportedOperation(
            f"{type(self).__name__} does not support key generation; "
            "provision the key in the HSM/KMS and reference its key_id")

    def destroy_key(self, key_id: str) -> None:
        """Destroy the key pair behind ``key_id``, or refuse."""
        raise UnsupportedOperation(
            f"{type(self).__name__} does not support key destruction")

    def close(self) -> None:
        """Release sessions or handles.  Must be idempotent."""

    def __enter__(self) -> "HsmProvider":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.close()
        return False


class HsmPublicKey:
    """Bubble/cryptography-shaped public key backed by an HSM provider.

    Exposes ``verify(signature, message)`` (raising ``InvalidSignature`` on
    failure, matching ``cryptography``) and ``public_bytes_raw()`` so it can
    stand in where Bubble's signing helpers expect a public-key object.
    """

    def __init__(self, provider: HsmProvider, key_id: str,
                 info: KeyInfo | None = None) -> None:
        self._provider = provider
        self._key_id = check_key_id(key_id)
        self._info = info if info is not None else provider.public_key(key_id)

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def algorithm(self) -> str:
        return self._info.algorithm

    def public_bytes_raw(self) -> bytes:
        return self._info.public_key

    def verify(self, signature: bytes, message: bytes) -> None:
        if not self._provider.verify(self._key_id, message, signature):
            from cryptography.exceptions import InvalidSignature
            raise InvalidSignature(
                f"HSM verification refused the signature for {self._key_id!r}")

    def __repr__(self) -> str:
        return (f"HsmPublicKey(key_id={self._key_id!r}, "
                f"algorithm={self.algorithm!r})")


class HsmKey:
    """Signing facade with the shape Bubble's signing code expects.

    ``sign(message)`` delegates to the provider; ``public_key()`` returns an
    :class:`HsmPublicKey`; ``public_key_bytes()`` returns the canonical raw
    bytes.  The private key never leaves the provider.
    """

    def __init__(self, provider: HsmProvider, key_id: str) -> None:
        self._provider = provider
        self.key_id = check_key_id(key_id)

    @property
    def algorithm(self) -> str:
        return self._provider.public_key(self.key_id).algorithm

    def public_key(self) -> HsmPublicKey:
        return HsmPublicKey(
            self._provider, self.key_id,
            self._provider.public_key(self.key_id))

    def public_key_bytes(self) -> bytes:
        return self._provider.public_key(self.key_id).public_key

    def sign(self, message: bytes) -> bytes:
        return self._provider.sign(self.key_id, message)

    def verify(self, signature: bytes, message: bytes) -> bool:
        return self._provider.verify(self.key_id, message, signature)

    def __repr__(self) -> str:
        return f"HsmKey(key_id={self.key_id!r})"
