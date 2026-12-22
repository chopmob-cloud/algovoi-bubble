# SPDX-License-Identifier: Apache-2.0
"""era_custody.py — additive threshold root custody over the unchanged ERA core.

This module wraps ``shamir_split.py`` to split a 32-byte ERA root seed into
k-of-n shares and reconstruct it only inside a short-lived context. It does
not alter ``era_kdf``, ``bubble_life``, ``EpochStore``, ``destroy_order`` or
the seal format.

Honest limits:
- ``shamir_split.combine_verified`` returns immutable ``bytes`` and
  ``bubble_life.key_at`` makes its own ``bytes(seed)`` copy; interpreter
  copies may also exist. Wiping the context's internal ``bytearray`` is
  best-effort and does NOT wipe the root itself.
- Software threshold custody is not hardware non-exportability or tamper
  resistance. During reconstruction the root exists in process memory, and
  k colluding share holders or a compromised quorum host can derive every
  era. A k-1 subset reveals no information under the Shamir assumption.
- Re-splitting the same root with fresh randomness creates new shares but
  does not revoke old threshold shares; true revocation needs a new root
  and re-sealing.

Sandbox reference model only; Stage 4 live issuance is outside the v1.0.0 scope and adopter-owned.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Any

import bubble_life as BL
import era_kdf as EK
import shamir_split as SS

SEED_LEN = 32
VERSION = 1
ROOT_DOMAIN = b"bubble-era-root-v1|"
MIN_SHARES = 1
MAX_SHARES = 255

_METADATA_KEYS = ("version", "k", "n", "commitments", "root_commitment")


class CustodyError(Exception):
    """Base error for the threshold root custody overlay."""


class CustodyValidationError(CustodyError):
    """Raised when seeds, shares, commitments or metadata fail validation."""


class CustodyClosedError(CustodyError):
    """Raised for use after exit, re-entry, nesting or a failed enter."""


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _root_commitment(seed: bytes, *, version: int, k: int, n: int) -> bytes:
    """Bind version, k, n and the seed so metadata cannot be altered freely."""
    preimage = ROOT_DOMAIN + struct.pack(">BBB", version, k, n) + seed
    return hashlib.sha256(preimage).digest()


def _validate_metadata(metadata: Any) -> dict:
    if not isinstance(metadata, dict):
        raise CustodyValidationError("metadata must be a dict")
    missing = [name for name in _METADATA_KEYS if name not in metadata]
    if missing:
        raise CustodyValidationError(f"metadata missing keys: {missing}")
    version = metadata["version"]
    k = metadata["k"]
    n = metadata["n"]
    commitments = metadata["commitments"]
    root_commitment = metadata["root_commitment"]
    if not (_is_int(version) and _is_int(k) and _is_int(n)):
        raise CustodyValidationError("metadata version, k and n must be integers")
    if version != VERSION:
        raise CustodyValidationError(f"unsupported custody version: {version}")
    if not (MIN_SHARES <= k <= n <= MAX_SHARES):
        raise CustodyValidationError("metadata k/n out of range")
    if not isinstance(commitments, (list, tuple)) or len(commitments) == 0:
        raise CustodyValidationError("metadata commitments must be a non-empty list")
    if len(commitments) != n:
        raise CustodyValidationError("metadata commitments length must equal n")
    if not all(isinstance(c, str) and len(c) == 64 for c in commitments):
        raise CustodyValidationError("metadata commitments must be 64-character hex strings")
    if not isinstance(root_commitment, str) or len(root_commitment) != 64:
        raise CustodyValidationError("metadata root_commitment must be a 64-character hex string")
    return metadata


def split_root(seed: bytes, *, threshold: int, shares: int) -> dict:
    """Split a 32-byte root seed into ``shares`` shards with ``threshold``.

    Returns shards plus a metadata dict whose root commitment binds the
    version, k, n and the seed. Refuses a non-bytes or non-32-byte seed and
    invalid parameters.
    """
    if not isinstance(seed, bytes):
        raise CustodyValidationError("seed must be bytes")
    if len(seed) != SEED_LEN:
        raise CustodyValidationError("seed must be exactly 32 bytes")
    if not _is_int(threshold) or not _is_int(shares):
        raise CustodyValidationError("threshold and shares must be integers")
    if not (MIN_SHARES <= threshold <= shares <= MAX_SHARES):
        raise CustodyValidationError("require 1 <= threshold <= shares <= 255")
    try:
        parts = SS.split(seed, threshold=threshold, shares=shares)
    except SS.ShamirError as exc:
        raise CustodyValidationError(str(exc)) from exc
    commitment = _root_commitment(seed, version=VERSION, k=threshold, n=shares)
    metadata = {
        "version": VERSION,
        "k": threshold,
        "n": shares,
        "commitments": list(parts["commitments"]),
        "root_commitment": commitment.hex(),
    }
    return {
        "shards": list(parts["shards"]),
        "commitments": list(parts["commitments"]),
        "k": threshold,
        "n": shares,
        "version": VERSION,
        "root_commitment": commitment.hex(),
        "metadata": metadata,
    }


def reconstruct_root(shards, *, metadata: dict) -> bytearray:
    """Reconstruct a root seed from at least k shares and verify its commitment."""
    meta = _validate_metadata(metadata)
    try:
        raw = SS.combine_verified(
            shards, threshold=meta["k"], commitments=meta["commitments"]
        )
    except SS.ShamirError as exc:
        raise CustodyValidationError(str(exc)) from exc
    except Exception as exc:
        raise CustodyValidationError(str(exc)) from exc
    if len(raw) != SEED_LEN:
        raise CustodyValidationError("reconstructed seed has the wrong length")
    commitment = _root_commitment(
        raw, version=meta["version"], k=meta["k"], n=meta["n"]
    ).hex()
    if not hmac.compare_digest(commitment, meta["root_commitment"].lower()):
        raise CustodyValidationError("root commitment mismatch")
    return bytearray(raw)


def _wipe(buf: bytearray) -> None:
    for index in range(len(buf)):
        buf[index] = 0


class RootCustody:
    """Short-lived reconstructed root context with best-effort buffer wiping.

    The context owns an internal bytearray; it does not expose mutable root
    copies. Any use after exit, after a failed ``__enter__``, re-entry or
    nesting raises :class:`CustodyClosedError`.
    """

    def __init__(self, shards, *, metadata: dict) -> None:
        self._shards = shards
        self._metadata = metadata
        self._buffer: bytearray | None = None
        self._active = False
        self._closed = False

    def __repr__(self) -> str:
        return (
            f"RootCustody(active={self._active!r}, closed={self._closed!r}, "
            f"root=<redacted>)"
        )

    def __enter__(self) -> "RootCustody":
        if self._closed or self._active:
            raise CustodyClosedError("custody context is closed or already active")
        self._active = True
        try:
            self._buffer = reconstruct_root(self._shards, metadata=self._metadata)
        except Exception:
            self._active = False
            self._closed = True
            self._buffer = None
            raise
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        if self._buffer is not None:
            _wipe(self._buffer)
        self._active = False
        self._closed = True
        return False

    def _require_open(self) -> bytearray:
        if self._closed or not self._active or self._buffer is None:
            raise CustodyClosedError("custody context is not open")
        return self._buffer

    def key_at(self, era: int) -> bytes:
        return BL.key_at(self._require_open(), era)

    def derive_era_key(
        self,
        *,
        suite_id: str,
        era: int,
        habitat_digest: bytes,
        mlkem_ct_digest: bytes,
        purpose: str,
    ) -> bytes:
        return EK.derive_era_key(
            self._require_open(),
            suite_id=suite_id,
            era=era,
            habitat_digest=habitat_digest,
            mlkem_ct_digest=mlkem_ct_digest,
            purpose=purpose,
        )

    def seal(self, plaintext: bytes, *, era: int, habitat: bytes) -> bytes:
        # Removed in the 2026-12-22 v1.0.0 update: a key derived from the root can be derived again, so
        # data sealed under it can never be shredded. open_() still reads it.
        self._require_open()
        raise CustodyValidationError(
            "sealing under a root-derived key was removed in v1.0.0 (updated 2026-12-22); "
            "use EpochStore.create() and bubble_life.seal()"
        )

    def open_(self, blob: bytes, *, era: int, habitat: bytes) -> bytes:
        key = self.key_at(era)
        return BL.open_(key, blob, epoch=era, habitat=habitat)


def seal_with_shares(
    plaintext: bytes, *, shards, metadata: dict, era: int, habitat: bytes
) -> bytes:
    with RootCustody(shards, metadata=metadata) as custody:
        return custody.seal(plaintext, era=era, habitat=habitat)


def open_with_shares(
    blob: bytes, *, shards, metadata: dict, era: int, habitat: bytes
) -> bytes:
    with RootCustody(shards, metadata=metadata) as custody:
        return custody.open_(blob, era=era, habitat=habitat)
