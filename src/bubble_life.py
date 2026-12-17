# SPDX-License-Identifier: Apache-2.0
# bubble_life.py
# Implementation of the bubble lifecycle gate as specified by the tests.

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# Constants
RATCHET_LABEL: bytes = b"bubble ratchet"
KEY_BYTES: int = 32
NONCE_BYTES: int = 12
TAG_BYTES: int = 16  # AESGCM tag length
MAX_EPOCH: int = 100_000  # bound the ratchet work an untrusted epoch can demand

# Exception
class LifeError(ValueError):
    """All lifecycle related errors raise this."""
    pass

# Ratchet functions
def _check_key(key: bytes | bytearray) -> None:
    if not isinstance(key, (bytes, bytearray)):
        raise LifeError("Key must be bytes")
    if len(key) != KEY_BYTES:
        raise LifeError(f"Key must be {KEY_BYTES} bytes")

def ratchet(dek: bytes, epoch: int) -> bytes:
    """
    Derive the key for ``epoch`` from ``dek`` (the key of the previous epoch).
    ``epoch`` must be >= 2.

    This is a forward-only ratchet step. The derivation has no inverse, so a later key cannot
    recover an earlier one. Any holder of an earlier epoch key can derive every later epoch key
    by calling ``ratchet`` repeatedly, so an earlier key must be protected like the seed.
    """
    _check_key(dek)
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 2:
        raise LifeError("epoch must be an integer >= 2 for ratchet")
    if epoch > MAX_EPOCH:
        raise LifeError("epoch exceeds the supported maximum")
    # info = label || epoch (big‑endian 8‑byte)
    info = RATCHET_LABEL + struct.pack(">Q", epoch)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=None,
        info=info,
    )
    return hkdf.derive(dek)

def key_at(seed: bytes | bytearray, epoch: int) -> bytes:
    """
    Deterministically compute the key for ``epoch`` by applying the forward-only ratchet to
    ``seed`` (epoch 1). A later epoch key cannot be walked back to an earlier epoch key; an
    earlier epoch key can derive every later epoch key by ratcheting forward.
    """
    _check_key(seed)
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1:
        raise LifeError("epoch must be an integer >= 1 for key_at")
    if epoch > MAX_EPOCH:
        raise LifeError("epoch exceeds the supported maximum")
    key = bytes(seed)
    if epoch == 1:
        return key
    for e in range(2, epoch + 1):
        key = ratchet(key, e)
    return key

# Seal / Open
def _make_aad(epoch: int, habitat: bytes | bytearray) -> bytes:
    """
    Construct AAD that binds both epoch and habitat (including habitat length).
    """
    if not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1 or epoch > MAX_EPOCH:
        raise LifeError("epoch must be an integer in [1, MAX_EPOCH] for AAD")
    if not isinstance(habitat, (bytes, bytearray)):
        raise LifeError("habitat must be bytes")
    habitat = bytes(habitat)
    if len(habitat) > 0xFFFFFFFF:
        raise LifeError("habitat is too long for AAD")
    epoch_bytes = struct.pack(">Q", epoch)          # 8‑byte big endian
    length_bytes = struct.pack(">I", len(habitat))  # 4‑byte length
    return epoch_bytes + length_bytes + habitat

def seal(key: bytes, plaintext: bytes, *, epoch: int, habitat: bytes | bytearray) -> bytes:
    """
    Encrypt ``plaintext`` with ``key`` using AES‑GCM.
    Returns ``nonce || ciphertext || tag``.
    """
    _check_key(key)
    if not isinstance(plaintext, (bytes, bytearray)):
        raise LifeError("plaintext must be bytes")
    aad = _make_aad(epoch, habitat)
    nonce = os.urandom(NONCE_BYTES)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)  # includes tag
    return nonce + ciphertext

def open_(key: bytes, blob: bytes, *, epoch: int, habitat: bytes | bytearray) -> bytes:
    """
    Decrypt ``blob`` (nonce || ciphertext || tag) with ``key``.
    Raises LifeError on any problem (truncated, tampered, wrong AAD, etc.).
    """
    _check_key(key)
    if not isinstance(blob, (bytes, bytearray)):
        raise LifeError("blob must be bytes")
    min_len = NONCE_BYTES + TAG_BYTES
    if len(blob) < min_len:
        raise LifeError("blob is too short")
    nonce = blob[:NONCE_BYTES]
    ciphertext = blob[NONCE_BYTES:]
    aad = _make_aad(epoch, habitat)
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ciphertext, aad)
    except (InvalidTag, ValueError) as exc:
        raise LifeError("decryption failed") from exc

# Policy handling
@dataclass(frozen=True)
class Policy:
    name: str
    stale_after_days: int
    destroy_after_days: int | None = None
    retains_past: bool = False

    def __post_init__(self) -> None:
        if self.name not in ("death", "dormancy"):
            raise LifeError("unknown policy")
        if (not isinstance(self.stale_after_days, int) or isinstance(self.stale_after_days, bool)
                or self.stale_after_days < 0):
            raise LifeError("stale_after_days must be a non‑negative integer")
        if self.destroy_after_days is not None:
            if (not isinstance(self.destroy_after_days, int)
                    or isinstance(self.destroy_after_days, bool) or self.destroy_after_days < 0):
                raise LifeError("destroy_after_days must be a non‑negative integer")
            if self.destroy_after_days < self.stale_after_days:
                raise LifeError("destroy_after_days must be >= stale_after_days")
        elif self.name == "dormancy":
            raise LifeError("dormancy requires destroy_after_days")
        if self.name == "death" and self.retains_past:
            raise LifeError("death policy cannot retain past epochs")

def death(*, stale_after_days: int = 2) -> Policy:
    """
    Policy with no dormant tail. Only the current epoch is openable.
    """
    if not isinstance(stale_after_days, int) or stale_after_days < 0:
        raise LifeError("stale_after_days must be a non‑negative integer")
    return Policy(name="death", stale_after_days=stale_after_days, destroy_after_days=stale_after_days, retains_past=False)

def dormancy(*, stale_after_days: int, destroy_after_days: int) -> Policy:
    """
    Policy that allows a window of ``destroy_after_days`` epochs to open older blobs.
    """
    if not (isinstance(stale_after_days, int) and isinstance(destroy_after_days, int)):
        raise LifeError("stale_after_days and destroy_after_days must be integers")
    if stale_after_days < 0 or destroy_after_days < 0:
        raise LifeError("day counts must be non‑negative")
    if destroy_after_days < stale_after_days:
        raise LifeError("destroy_after_days must be >= stale_after_days")
    return Policy(name="dormancy", stale_after_days=stale_after_days,
                  destroy_after_days=destroy_after_days, retains_past=True)

def health(policy: Policy, *, days_idle: int) -> str:
    """
    Return "alive", "starving", or "dead" according to the policy.
    """
    if not isinstance(days_idle, int) or isinstance(days_idle, bool):
        raise LifeError("days_idle must be an integer")
    if days_idle < 0:
        raise LifeError("days_idle cannot be negative")
    if policy.name == "death":
        return "alive" if days_idle <= policy.stale_after_days else "dead"
    elif policy.name == "dormancy":
        if days_idle <= policy.stale_after_days:
            return "alive"
        elif days_idle <= policy.destroy_after_days:
            return "starving"
        else:
            return "dead"
    else:
        raise LifeError("unknown policy")

def openable(policy: Policy, *, blob_epoch: int, current_epoch: int, days_idle: int) -> bool:
    """
    Pure function: can a blob from ``blob_epoch`` be opened under ``policy``
    given the current epoch and idle days?
    """
    if (not isinstance(blob_epoch, int) or isinstance(blob_epoch, bool)
            or not isinstance(current_epoch, int) or isinstance(current_epoch, bool)
            or blob_epoch < 1 or blob_epoch > MAX_EPOCH
            or current_epoch < 1 or current_epoch > MAX_EPOCH):
        raise LifeError("epoch arguments must be integers in [1, MAX_EPOCH]")
    if blob_epoch > current_epoch:
        return False  # future blobs are never openable
    state = health(policy, days_idle=days_idle)
    if state == "dead":
        return False
    if policy.name == "death":
        return blob_epoch == current_epoch
    elif policy.name == "dormancy":
        # allowed if within the retain window
        if policy.destroy_after_days is None:
            return False
        return (current_epoch - blob_epoch) <= policy.destroy_after_days
    else:
        raise LifeError("unknown policy")

def advance(current_epoch: int) -> int:
    """
    Move forward exactly one epoch.
    """
    if not isinstance(current_epoch, int) or isinstance(current_epoch, bool) or current_epoch < 1:
        raise LifeError("current_epoch must be a positive integer")
    if current_epoch >= MAX_EPOCH:
        raise LifeError("current_epoch cannot advance past MAX_EPOCH")
    return current_epoch + 1
