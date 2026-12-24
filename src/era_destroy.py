# SPDX-License-Identifier: Apache-2.0
"""era_destroy.py — custodian-bound era store with terminal destruction.

This module provides the only Bubble era path that does not rest on a software
key copy.  Era keys are created inside an external custodian, are used only
inside that custodian for sealing and opening, and are never returned to
Python.  The application store on disk holds no key material and no vault key:
only a random ``store_id``, the era numbers, and tombstones.  ``destroy()``
calls the custodian to destroy the per-era key and then records a tombstone.
Restoring an older backup of this store directory cannot resurrect an era,
because the custodian is the authority and its key is gone.

Trust boundary — stated, not implied
------------------------------------
- "After destroy no copy remains" holds only if the custodian is a genuine
  non-exportable key boundary, generates one independent random key per
  ``(store_id, era)``, has no master key that could re-derive them, and its
  own key store has no restorable backup.  A custodian that exports keys,
  derives them, or can be rolled back reopens the gap; this module cannot
  detect that.  ``ReferenceCustodian`` is an in-process test double only.
- Plaintext returned by ``open_`` or seen before destroy cannot be recalled.
- A remote verifier that does not hold the custodian cannot tell that an era
  is dead; there is no public retirement proof here.
- There is no ``put``/import, no key derivation, and no returned era key in
  this API.  Callers holding a seed or a copied key must use ``EpochStore``
  and cannot claim terminal destruction.
- If a ``create`` succeeds in the custodian but the index save fails, the
  custodian may hold an unused key for an era the index does not list; a
  retry of ``create(era)`` adopts that key (``create`` is idempotent).
- ``status()`` writes a tombstone only when the custodian explicitly reports
  ``destroyed``.  A custodian that reports ``unknown`` or raises
  ``EraUnknownError`` (for example the store was opened against a wrong or
  unloaded custodian) is reported as ``unknown`` and does not tombstone the
  local record.  A ``destroy()`` that cannot confirm destruction leaves the
  era ``pending`` and raises, so it can be retried against the right
  custodian rather than falsely declared destroyed.
- A rolled-back store index can hide eras created after that snapshot.
  ``eras()`` and ``prune()`` see only index entries; ``destroy(era)`` consults
  the custodian for an unlisted era and destroys it if the custodian reports
  it alive or pending.  Keep the index current; do not rely on ``prune()``
  alone after a restore.

Era independence: each ``create`` calls the custodian for that
``(store_id, era)``; namespaces are random 32-byte store ids.  The reference
custodian seals with AES-256-GCM binding store id, era, epoch and habitat into
the AAD; any custodian must bind all four in its own AAD or key schedule, since
keys are per (store_id, era) and never shared.  The store directory itself is a
trust boundary: an attacker who can rewrite ``index.json`` can change
``store_id`` and address another namespace in the same custodian.  A custodian
that lies consistently about both ``destroy`` and ``status`` defeats the
post-destroy verification; this module can only catch partial lies.
"""

from __future__ import annotations

import json
import os
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import TypeGuard

import bubble_life as BL
import epoch_store as _ES
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class EraDestroyError(ValueError):
    """Base error for the custodian-bound era store."""


class EraUnknownError(EraDestroyError):
    """The store or the custodian has no key for this era."""


class EraDestroyedError(EraDestroyError):
    """The era key has been destroyed and cannot be used again."""


class EraDestroyPendingError(EraDestroyError):
    """A destroy is in progress or was interrupted; the era is not usable."""


class CustodianUnsupported(EraDestroyError):
    """The custodian lacks a capability this store requires."""


class CustodianError(RuntimeError):
    """The custodian failed or refused an operation."""


class PruneIncompleteError(EraDestroyError):
    """prune() destroyed some eras but failed on others."""

    def __init__(self, destroyed: list[int], failures: dict[int, Exception]) -> None:
        self.destroyed = destroyed
        self.failures = failures
        super().__init__(
            "prune incomplete: destroyed "
            + (", ".join(str(e) for e in destroyed) or "none")
            + "; failed "
            + ", ".join(f"{e} ({type(exc).__name__})" for e, exc in sorted(failures.items()))
        )


REQUIRED_CAPABILITIES = frozenset({"era-bound-key", "terminal-destroy"})

STATUS_ALIVE = "alive"
STATUS_DESTROYED = "destroyed"
STATUS_PENDING = "pending"
STATUS_UNKNOWN = "unknown"

_INDEX_VERSION = 1
_STORE_ID_BYTES = 32
_MAX_ERA = (1 << 64) - 1


def _is_int(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_era(era: object) -> int:
    if not _is_int(era) or era <= 0 or era > _MAX_ERA:
        raise EraDestroyError("era must be an integer in [1, 2**64 - 1]")
    return era


def _check_epoch_habitat(epoch: object, habitat: object) -> tuple[int, bytes]:
    if not _is_int(epoch) or epoch < 1 or epoch > BL.MAX_EPOCH:
        raise EraDestroyError("epoch must be an integer in [1, MAX_EPOCH]")
    if not isinstance(habitat, (bytes, bytearray)):
        raise EraDestroyError("habitat must be bytes")
    if len(habitat) > 0xFFFFFFFF:
        raise EraDestroyError("habitat is too long")
    return epoch, bytes(habitat)


def _check_store_id(store_id: object) -> bytes:
    if not isinstance(store_id, (bytes, bytearray)) or len(store_id) != _STORE_ID_BYTES:
        raise EraDestroyError("store_id must be exactly 32 bytes")
    return bytes(store_id)


_SEAL_MAGIC = b"BUBBLE-ERA-DESTROY-V1\x00"
_NONCE_BYTES = 12
_TAG_BYTES = 16


def _seal_aad(store_id: bytes, era: int, epoch: int, habitat: bytes) -> bytes:
    return (
        b"bubble-era-destroy-v1|"
        + store_id
        + era.to_bytes(8, "big")
        + epoch.to_bytes(8, "big")
        + len(habitat).to_bytes(4, "big")
        + habitat
    )


class EraDestroyCustodian(ABC):
    """Boundary that holds per-era keys and destroys them terminally.

    Implementations must provide one independent random key per
    ``(store_id, era)``, never export key material, offer no derivation or
    import path for a key, and make ``destroy`` permanent including any
    restore of the custodian's own backups.  ``capabilities`` is checked by the
    store; it is an operator contract, not remote attestation.
    """

    @abstractmethod
    def capabilities(self) -> frozenset[str]:
        """Capabilities this custodian actually provides; no defaults."""

    @abstractmethod
    def create(self, store_id: bytes, era: int) -> None:
        """Create one independent random key for ``(store_id, era)``.

        Must be idempotent for a live key (leave it and return), so a retry
        after a store index-save failure adopts the key rather than wedging or
        destroying the era number.  Must raise ``EraDestroyedError`` if the
        era was terminally destroyed.
        """

    @abstractmethod
    def seal(
        self,
        store_id: bytes,
        era: int,
        plaintext: bytes,
        *,
        epoch: int,
        habitat: bytes,
    ) -> bytes:
        """Seal plaintext under the era key; plaintext is returned only by open."""

    @abstractmethod
    def open_(
        self,
        store_id: bytes,
        era: int,
        blob: bytes,
        *,
        epoch: int,
        habitat: bytes,
    ) -> bytes:
        """Open a blob under the era key or raise a custody error."""

    @abstractmethod
    def destroy(self, store_id: bytes, era: int) -> bool:
        """Terminally destroy the era key.

        Returns True if the key was destroyed by this call, False if it was
        already destroyed.  Raises ``EraUnknownError`` if no key exists.
        """

    @abstractmethod
    def status(self, store_id: bytes, era: int) -> str:
        """Return one of the STATUS_* constants for ``(store_id, era)``."""

    @abstractmethod
    def close(self) -> None:
        """Drop any sessions/handles; further calls refuse."""


@dataclass
class _Index:
    store_id: bytes
    eras: set[int]
    destroyed: set[int]
    pending: set[int]

    def to_json(self) -> bytes:
        payload = {
            "version": _INDEX_VERSION,
            "store_id": self.store_id.hex(),
            "eras": sorted(self.eras),
            "destroyed": sorted(self.destroyed),
            "pending": sorted(self.pending),
        }
        return json.dumps(payload, separators=(",", ":")).encode("utf-8")

    @classmethod
    def from_bytes(cls, raw: bytes) -> "_Index":
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise EraDestroyError("store index is corrupt") from exc
        if not isinstance(data, dict) or data.get("version") != _INDEX_VERSION:
            raise EraDestroyError("store index has an unsupported version")
        store_hex = data.get("store_id")
        if not isinstance(store_hex, str):
            raise EraDestroyError("store index has an invalid store_id")
        store_hex = store_hex.lower()
        if len(store_hex) != 2 * _STORE_ID_BYTES or any(
            ch not in "0123456789abcdef" for ch in store_hex
        ):
            raise EraDestroyError("store index has an invalid store_id")

        def _era_set(name: str) -> set[int]:
            value = data.get(name)
            if not isinstance(value, list):
                raise EraDestroyError(f"store index field {name} is invalid")
            out: set[int] = set()
            for item in value:
                if not _is_int(item) or item <= 0 or item > _MAX_ERA:
                    raise EraDestroyError(f"store index field {name} has an invalid era")
                if item in out:
                    raise EraDestroyError(f"store index field {name} has a duplicate")
                out.add(int(item))
            return out

        eras = _era_set("eras")
        destroyed = _era_set("destroyed")
        pending = _era_set("pending")
        if eras & destroyed or pending & destroyed or not pending <= eras:
            raise EraDestroyError("store index has inconsistent era sets")
        return cls(
            store_id=bytes.fromhex(store_hex),
            eras=eras,
            destroyed=destroyed,
            pending=pending,
        )


class DestroyableEraStore:
    """Era store backed by an :class:`EraDestroyCustodian`.

    On-disk state is only ``index.json``.  No key or vault-key bytes are
    written.  Every operation reloads the index under the store lock, and
    open/seal delegate to the custodian, which remains the sole authority on
    whether an era is alive.
    """

    def __init__(self, root: str, *, custodian: EraDestroyCustodian, window: int = 64) -> None:
        if not _is_int(window) or window < 1:
            raise EraDestroyError("window must be an integer >= 1")
        if not isinstance(custodian, EraDestroyCustodian):
            raise CustodianUnsupported("custodian must implement EraDestroyCustodian")
        caps = custodian.capabilities()
        if not isinstance(caps, (set, frozenset)) or not REQUIRED_CAPABILITIES.issubset(set(caps)):
            raise CustodianUnsupported(
                "custodian does not provide the required capabilities: "
                + ", ".join(sorted(REQUIRED_CAPABILITIES))
            )
        if os.path.islink(root):
            raise EraDestroyError("store root must not be a symlink")
        os.makedirs(root, mode=0o700, exist_ok=True)
        if os.path.islink(root):
            raise EraDestroyError("store root must not be a symlink")
        if os.name != "nt":
            try:
                os.chmod(root, 0o700)
            except OSError as exc:
                raise EraDestroyError("cannot restrict store root permissions") from exc
        self.root = root
        self.window = int(window)
        self._custodian = custodian
        self._index_path = os.path.join(root, "index.json")

        with _ES._store_lock(self.root):
            if not os.path.lexists(self._index_path):
                index = _Index(
                    store_id=os.urandom(_STORE_ID_BYTES),
                    eras=set(),
                    destroyed=set(),
                    pending=set(),
                )
                self._save(index)
            else:
                self._load()

    # ------------------------------------------------------------------ #
    # Index helpers
    # ------------------------------------------------------------------ #
    def _load(self) -> _Index:
        try:
            with open(self._index_path, "rb") as f:
                raw = f.read()
        except FileNotFoundError as exc:
            raise EraDestroyError("store index is missing") from exc
        except OSError as exc:
            raise EraDestroyError("cannot read store index") from exc
        return _Index.from_bytes(raw)

    def _save(self, index: _Index) -> None:
        try:
            _ES._atomic_write(self._index_path, index.to_json())
        except Exception as exc:
            raise EraDestroyError("cannot save store index") from exc

    def _require_readable(self, index: _Index, era: int, *, allow_pending: bool = False) -> None:
        if era in index.destroyed:
            raise EraDestroyedError("era has been destroyed")
        if era in index.pending:
            if allow_pending:
                return
            raise EraDestroyPendingError("era destruction is pending")
        if era not in index.eras:
            raise EraUnknownError("unknown era")

    def _record_custodian_destroyed(self, era: int) -> None:
        """Best-effort tombstone repair after a restored store backup."""
        index = self._load()
        changed = False
        if era in index.eras:
            index.eras.discard(era)
            changed = True
        if era in index.pending:
            index.pending.discard(era)
            changed = True
        if era not in index.destroyed:
            index.destroyed.add(era)
            changed = True
        if changed:
            try:
                self._save(index)
            except EraDestroyError:
                pass

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #
    @property
    def store_id(self) -> bytes:
        with _ES._store_lock(self.root):
            return self._load().store_id

    def status(self, era: int) -> str:
        """Custodian-authoritative for liveness; local tombstones/pending win.

        Only an explicit ``destroyed`` status from the custodian writes a
        tombstone and repairs the index.  An ``unknown`` status or
        ``EraUnknownError`` is reported as ``STATUS_UNKNOWN`` without writing,
        so a wrong, empty or restarted custodian cannot tombstone a live era.
        """
        era = _check_era(era)
        with _ES._store_lock(self.root):
            index = self._load()
            if era in index.destroyed:
                return STATUS_DESTROYED
            if era in index.pending:
                return STATUS_PENDING
            if era not in index.eras:
                return STATUS_UNKNOWN
            try:
                custodian_status = self._custodian.status(index.store_id, era)
            except EraUnknownError:
                return STATUS_UNKNOWN
            except Exception as exc:
                raise CustodianError("custodian status failed") from exc
            if custodian_status == STATUS_ALIVE:
                return STATUS_ALIVE
            if custodian_status == STATUS_PENDING:
                return STATUS_PENDING
            if custodian_status == STATUS_DESTROYED:
                self._record_custodian_destroyed(era)
                return STATUS_DESTROYED
            if custodian_status == STATUS_UNKNOWN:
                return STATUS_UNKNOWN
            raise CustodianError("custodian returned an unknown status value")

    def eras(self) -> list[int]:
        with _ES._store_lock(self.root):
            index = self._load()
            candidates = sorted(e for e in index.eras if e not in index.pending)
        return [e for e in candidates if self.status(e) == STATUS_ALIVE]

    def create(self, era: int) -> None:
        era = _check_era(era)
        with _ES._store_lock(self.root):
            index = self._load()
            if era in index.destroyed:
                raise EraDestroyedError("cannot re-create a destroyed era")
            if era in index.pending:
                raise EraDestroyPendingError("era destruction is pending")
            if era in index.eras:
                raise EraDestroyError("era already exists")

            try:
                self._custodian.create(index.store_id, era)
            except EraDestroyError:
                raise
            except Exception as exc:
                raise CustodianError("custodian create failed") from exc

            index.eras.add(era)
            try:
                self._save(index)
            except Exception as save_exc:
                # The custodian may now hold an unused key for this era; create
                # is idempotent, so a later create(era) adopts that key.
                raise (
                    save_exc
                    if isinstance(save_exc, EraDestroyError)
                    else EraDestroyError("cannot save store index")
                ) from save_exc

    def seal(
        self,
        era: int,
        plaintext: bytes,
        *,
        epoch: int,
        habitat: bytes,
    ) -> bytes:
        era = _check_era(era)
        if not isinstance(plaintext, (bytes, bytearray)):
            raise EraDestroyError("plaintext must be bytes")
        epoch, habitat = _check_epoch_habitat(epoch, habitat)
        with _ES._store_lock(self.root):
            index = self._load()
            self._require_readable(index, era)
            try:
                blob = self._custodian.seal(
                    index.store_id, era, bytes(plaintext), epoch=epoch, habitat=habitat
                )
            except EraDestroyedError:
                self._record_custodian_destroyed(era)
                raise
            except EraDestroyError:
                raise
            except Exception as exc:
                raise CustodianError("custodian seal failed") from exc
            if not isinstance(blob, (bytes, bytearray)):
                raise CustodianError("custodian returned a non-bytes blob")
            return bytes(blob)

    def open_(
        self,
        era: int,
        blob: bytes,
        *,
        epoch: int,
        habitat: bytes,
    ) -> bytes:
        era = _check_era(era)
        if not isinstance(blob, (bytes, bytearray)):
            raise EraDestroyError("blob must be bytes")
        epoch, habitat = _check_epoch_habitat(epoch, habitat)
        with _ES._store_lock(self.root):
            index = self._load()
            self._require_readable(index, era)
            try:
                plaintext = self._custodian.open_(
                    index.store_id, era, bytes(blob), epoch=epoch, habitat=habitat
                )
            except EraDestroyedError:
                self._record_custodian_destroyed(era)
                raise
            except EraDestroyError:
                raise
            except Exception as exc:
                raise CustodianError("custodian open failed") from exc
            if not isinstance(plaintext, (bytes, bytearray)):
                raise CustodianError("custodian returned non-bytes plaintext")
            return bytes(plaintext)

    def destroy(self, era: int) -> bool:
        era = _check_era(era)
        with _ES._store_lock(self.root):
            index = self._load()
            if era in index.destroyed:
                return False
            if era not in index.eras and era not in index.pending:
                # A rolled-back index may not list an era the custodian still
                # holds; consult the custodian rather than refusing.
                try:
                    custodian_status = self._custodian.status(index.store_id, era)
                except EraUnknownError:
                    custodian_status = STATUS_UNKNOWN
                except Exception as exc:
                    raise CustodianError("custodian status failed") from exc
                if custodian_status == STATUS_DESTROYED:
                    index.destroyed.add(era)
                    self._save(index)
                    return False
                if custodian_status in (STATUS_ALIVE, STATUS_PENDING):
                    index.eras.add(era)
                else:
                    if custodian_status == STATUS_UNKNOWN:
                        raise EraUnknownError("unknown era")
                    raise CustodianError("custodian returned an unknown status value")

            if era not in index.pending:
                index.pending.add(era)
                self._save(index)

            try:
                destroyed_now = self._custodian.destroy(index.store_id, era)
            except EraUnknownError:
                # The custodian reports no key.  Do not write a tombstone here:
                # an explicit destroyed status is still required, and if the
                # custodian cannot confirm it the era stays pending on error.
                destroyed_now = False
            except EraDestroyError:
                raise
            except Exception as exc:
                raise CustodianError("custodian destroy failed") from exc
            if not isinstance(destroyed_now, bool):
                raise CustodianError("custodian destroy returned a non-boolean")

            try:
                status = self._custodian.status(index.store_id, era)
            except EraUnknownError:
                status = STATUS_UNKNOWN
            except Exception as exc:
                raise CustodianError("custodian status failed") from exc
            if status in (STATUS_ALIVE, STATUS_PENDING):
                raise CustodianError(
                    "custodian did not report the era as destroyed after destroy"
                )
            if status not in (STATUS_DESTROYED, STATUS_UNKNOWN):
                raise CustodianError("custodian returned an unknown status value")
            if status == STATUS_UNKNOWN and not destroyed_now:
                raise CustodianError(
                    "custodian did not confirm destruction; era left pending"
                )

            index.eras.discard(era)
            index.pending.discard(era)
            index.destroyed.add(era)
            self._save(index)
            return bool(destroyed_now)

    def prune(self, current: int) -> list[int]:
        """Destroy eras older than ``current - window``.

        Attempts every candidate even if one fails.  If any fail, raises
        ``PruneIncompleteError`` after processing all candidates, carrying the
        eras destroyed so far and the per-era failures.
        """
        if not _is_int(current) or current < 0:
            raise EraDestroyError("current must be a non-negative integer")
        threshold = current - self.window
        if threshold <= 1:
            return []
        with _ES._store_lock(self.root):
            index = self._load()
            candidates = sorted(e for e in index.eras if e < threshold)
        destroyed: list[int] = []
        failures: dict[int, Exception] = {}
        for era in candidates:
            try:
                if self.destroy(era):
                    destroyed.append(era)
            except (EraDestroyError, CustodianError) as exc:
                failures[era] = exc
        if failures:
            raise PruneIncompleteError(destroyed, failures)
        return destroyed


class ReferenceCustodian(EraDestroyCustodian):
    """In-memory custodian for tests and demos only.

    It holds keys in Python ``bytearray`` objects and zeroizes them on
    destroy, but it is software in the same address space as the caller: it
    is not non-exportable, can be memory-dumped, and has no hardware or
    backup boundary.  It must never be cited as a basis for a destruction
    guarantee; construct it only with ``allow_insecure_sandbox=True``.
    """

    def __init__(self, *, allow_insecure_sandbox: bool = False) -> None:
        if not allow_insecure_sandbox:
            raise CustodianError(
                "ReferenceCustodian is a test double; pass allow_insecure_sandbox=True"
            )
        self._keys: dict[tuple[bytes, int], bytearray] = {}
        self._destroyed: set[tuple[bytes, int]] = set()
        self._closed = False
        self._lock = threading.RLock()

    def capabilities(self) -> frozenset[str]:
        return frozenset({"era-bound-key", "terminal-destroy", "reference-sandbox"})

    def _require_open(self) -> None:
        if self._closed:
            raise CustodianError("custodian is closed")

    def _entry(self, store_id: bytes, era: int) -> tuple[bytes, int]:
        key = (_check_store_id(store_id), _check_era(era))
        return key

    def _key(self, entry: tuple[bytes, int]) -> bytearray:
        if entry in self._destroyed:
            raise EraDestroyedError("era has been destroyed")
        if entry not in self._keys:
            raise EraUnknownError("era key does not exist in the custodian")
        return self._keys[entry]

    def create(self, store_id: bytes, era: int) -> None:
        with self._lock:
            self._require_open()
            entry = self._entry(store_id, era)
            if entry in self._destroyed:
                raise EraDestroyedError("cannot re-create a destroyed era")
            if entry in self._keys:
                return
            self._keys[entry] = bytearray(os.urandom(32))

    def seal(
        self,
        store_id: bytes,
        era: int,
        plaintext: bytes,
        *,
        epoch: int,
        habitat: bytes,
    ) -> bytes:
        with self._lock:
            self._require_open()
            entry = self._entry(store_id, era)
            key = self._key(entry)
            if not isinstance(plaintext, (bytes, bytearray)):
                raise CustodianError("plaintext must be bytes")
            try:
                epoch_value, habitat_bytes = _check_epoch_habitat(epoch, habitat)
            except EraDestroyError as exc:
                raise CustodianError(f"seal refused: {exc}") from exc
            aad = _seal_aad(entry[0], entry[1], epoch_value, habitat_bytes)
            nonce = os.urandom(_NONCE_BYTES)
            try:
                ciphertext = AESGCM(bytes(key)).encrypt(nonce, bytes(plaintext), aad)
            except Exception as exc:
                raise CustodianError(f"seal refused: {exc}") from exc
            return _SEAL_MAGIC + nonce + ciphertext

    def open_(
        self,
        store_id: bytes,
        era: int,
        blob: bytes,
        *,
        epoch: int,
        habitat: bytes,
    ) -> bytes:
        with self._lock:
            self._require_open()
            entry = self._entry(store_id, era)
            key = self._key(entry)
            if not isinstance(blob, (bytes, bytearray)):
                raise CustodianError("blob must be bytes")
            try:
                epoch_value, habitat_bytes = _check_epoch_habitat(epoch, habitat)
            except EraDestroyError as exc:
                raise CustodianError(f"open refused: {exc}") from exc
            blob_bytes = bytes(blob)
            if (
                len(blob_bytes) < len(_SEAL_MAGIC) + _NONCE_BYTES + _TAG_BYTES
                or not blob_bytes.startswith(_SEAL_MAGIC)
            ):
                raise CustodianError("open refused: blob is not a valid era-destroy seal")
            nonce = blob_bytes[len(_SEAL_MAGIC):len(_SEAL_MAGIC) + _NONCE_BYTES]
            ciphertext = blob_bytes[len(_SEAL_MAGIC) + _NONCE_BYTES:]
            aad = _seal_aad(entry[0], entry[1], epoch_value, habitat_bytes)
            try:
                return AESGCM(bytes(key)).decrypt(nonce, ciphertext, aad)
            except (InvalidTag, ValueError) as exc:
                raise CustodianError("open refused: decryption failed") from exc

    def destroy(self, store_id: bytes, era: int) -> bool:
        with self._lock:
            self._require_open()
            entry = self._entry(store_id, era)
            if entry in self._destroyed:
                return False
            key = self._keys.pop(entry, None)
            if key is None:
                raise EraUnknownError("era key does not exist in the custodian")
            for i in range(len(key)):
                key[i] = 0
            self._destroyed.add(entry)
            return True

    def status(self, store_id: bytes, era: int) -> str:
        with self._lock:
            self._require_open()
            entry = self._entry(store_id, era)
            if entry in self._destroyed:
                return STATUS_DESTROYED
            if entry in self._keys:
                return STATUS_ALIVE
            return STATUS_UNKNOWN

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            for key in self._keys.values():
                for i in range(len(key)):
                    key[i] = 0
            self._keys.clear()
            self._closed = True

