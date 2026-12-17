# SPDX-License-Identifier: Apache-2.0
import hashlib
import hmac
import json
import os
import stat
import tempfile
from dataclasses import dataclass
from typing import List

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class StoreError(ValueError):
    """Unified error type for all store‑related problems."""


def _check_vault_key(vault_key: bytes) -> None:
    if not isinstance(vault_key, (bytes, bytearray)) or len(vault_key) != 32:
        raise StoreError("vault_key must be exactly 32 bytes")


def _pending_proof(vault_key: bytes, era: int) -> str:
    """Authenticate a persisted pending tombstone without re-reading the era file."""
    msg = b"epoch-store-pending-v1:" + era.to_bytes(8, "big")
    return hmac.new(bytes(vault_key), msg, hashlib.sha256).hexdigest()


def _open_regular_file(path: str, flags: int):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise StoreError("cannot stat era file") from exc
    if not stat.S_ISREG(st.st_mode):
        raise StoreError("era path must be a regular file")
    open_flags = flags | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, open_flags)
    except OSError as exc:
        raise StoreError("cannot open era file") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise StoreError("era path must be a regular file")
        if (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            raise StoreError("era path changed while opening")
    except Exception:
        os.close(fd)
        raise
    return os.fdopen(fd, "r+b" if (flags & os.O_RDWR) else "rb")


def _atomic_write(path: str, data: bytes) -> None:
    root = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=root)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
        try:
            dir_fd = os.open(root, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


@dataclass
class EpochStore:
    root: str
    window: int  # inclusive maximum era age in epochs (must be >= 1)

    def __post_init__(self) -> None:
        if not isinstance(self.window, int) or isinstance(self.window, bool) or self.window < 1:
            raise StoreError("window must be >= 1")
        if os.path.islink(self.root):
            raise StoreError("store root must not be a symlink")
        os.makedirs(self.root, mode=0o700, exist_ok=True)
        if os.path.islink(self.root):
            raise StoreError("store root must not be a symlink")
        os.chmod(self.root, 0o700)
        self._index_path = os.path.join(self.root, "index.json")
        self._load_index()

    # --------------------------------------------------------------------- #
    # Index handling (stores destroyed eras)
    # --------------------------------------------------------------------- #
    def _load_index(self) -> None:
        try:
            with open(self._index_path, "r", encoding="utf-8") as f:
                data = json.load(f)
                self._destroyed = set(data.get("destroyed", []))
                self._pending = set(data.get("pending", []))
                raw_proofs = data.get("pending_proofs", {})
                if not isinstance(raw_proofs, dict):
                    raise StoreError("Failed to load index")
                self._pending_proofs = {
                    int(k): v for k, v in raw_proofs.items()
                    if isinstance(v, str) and int(k) in self._pending
                }
        except FileNotFoundError:
            self._destroyed = set()
            self._pending = set()
            self._pending_proofs = {}
        except StoreError:
            raise
        except Exception as exc:
            raise StoreError("Failed to load index") from exc

    def _save_index(self) -> None:
        try:
            payload = {
                "destroyed": sorted(self._destroyed),
                "pending": sorted(self._pending),
                "pending_proofs": {str(era): self._pending_proofs[era]
                                   for era in sorted(self._pending)
                                   if era in self._pending_proofs},
            }
            _atomic_write(self._index_path, json.dumps(payload).encode("utf-8"))
        except Exception as exc:
            raise StoreError("Failed to save index") from exc

    # --------------------------------------------------------------------- #
    # Helpers
    # --------------------------------------------------------------------- #
    def _era_path(self, era: int) -> str:
        return os.path.join(self.root, f"{era:012d}")

    def _ensure_valid_era(self, era: int) -> None:
        if not isinstance(era, int) or isinstance(era, bool) or era <= 0:
            raise StoreError("era must be a positive integer")
        if era >= (1 << 64):
            raise StoreError("era must fit in an unsigned 64-bit integer")

    # --------------------------------------------------------------------- #
    # Public API
    # --------------------------------------------------------------------- #
    def eras(self) -> List[int]:
        """Return sorted list of eras that are currently stored (not destroyed)."""
        eras = []
        for name in os.listdir(self.root):
            if name == "index.json":
                continue
            if len(name) < 12 or len(name) > 20 or not name.isascii() or not name.isdigit():
                continue
            era = int(name)
            if era <= 0 or era >= (1 << 64):
                continue
            if name != f"{era:012d}":
                continue
            if era not in self._destroyed and era not in self._pending:
                eras.append(era)
        return sorted(eras)

    def put(self, era: int, key: bytes, *, vault_key: bytes) -> None:
        """Store a new era key encrypted with the vault key."""
        self._ensure_valid_era(era)
        _check_vault_key(vault_key)

        if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
            raise StoreError("key must be exactly 32 bytes")
        if era in self._destroyed or era in self._pending:
            raise StoreError("cannot resurrect a destroyed or pending-destroy era")
        path = self._era_path(era)
        if os.path.lexists(path):
            raise StoreError("era already stored")

        # Encrypt with AES‑GCM, random nonce, era as AAD
        aesgcm = AESGCM(bytes(vault_key))
        nonce = os.urandom(12)
        aad = era.to_bytes(8, "big")
        ciphertext = aesgcm.encrypt(nonce, key, aad)
        data = nonce + ciphertext

        # Atomic write with a private temp file created by mkstemp
        try:
            _atomic_write(path, data)
        except Exception as exc:
            raise StoreError("failed to write era file") from exc

    def get(
        self,
        era: int,
        *,
        vault_key: bytes,
        current: int | None = None,
    ) -> bytes:
        """Retrieve and decrypt an era key, respecting the retained window."""
        self._ensure_valid_era(era)
        _check_vault_key(vault_key)

        if era in self._destroyed:
            raise StoreError("era has been destroyed")
        if era in self._pending:
            raise StoreError("era destruction is pending")
        if current is not None:
            if era > current:
                raise StoreError("era is in the future")
            if era < current - self.window:
                raise StoreError("era outside retained window")

        return self._read_era_key(era, vault_key)

    def _read_era_key(self, era: int, vault_key: bytes) -> bytes:
        path = self._era_path(era)
        try:
            with _open_regular_file(path, os.O_RDONLY) as f:
                data = f.read()
        except FileNotFoundError as exc:
            raise StoreError("unknown era") from exc
        except StoreError:
            raise
        except OSError as exc:
            raise StoreError("cannot read era file") from exc
        if len(data) < 12:
            raise StoreError("corrupt era file")
        nonce = data[:12]
        ciphertext = data[12:]

        try:
            aesgcm = AESGCM(bytes(vault_key))
            aad = era.to_bytes(8, "big")
            key = aesgcm.decrypt(nonce, ciphertext, aad)
        except Exception as exc:
            raise StoreError("decryption failed") from exc
        if len(key) != 32:
            raise StoreError("decrypted key has invalid length")
        return key

    def prune(self, current: int, *, vault_key: bytes) -> List[int]:
        """
        Destroy all eras with era < current - window (older than the inclusive window), after
        proving the caller holds *vault_key*. Returns the list of eras destroyed by this call.
        """
        if not isinstance(current, int) or isinstance(current, bool) or current < 0:
            raise StoreError("invalid current value")
        _check_vault_key(vault_key)

        threshold = current - self.window
        if threshold <= 1:
            return []  # nothing to prune

        eras_to_prune = sorted(
            {era for era in self.eras() if era < threshold}
            | {era for era in self._pending if era < threshold}
        )
        if not eras_to_prune:
            return []
        # Authenticate every candidate before deleting anything: non-pending eras must decrypt
        # with the vault key; pending eras must carry the completion proof derived from the vault
        # key when their tombstone was persisted. A crash during the zero-overwrite can leave the
        # file partially zeroed and undecryptable, so the proof lets a later prune finish it while
        # still refusing callers who do not hold the vault key.
        for era in eras_to_prune:
            if era in self._pending:
                proof = self._pending_proofs.get(era)
                if proof is None:
                    raise StoreError("pending era has no completion proof")
                if not hmac.compare_digest(proof, _pending_proof(vault_key, era)):
                    raise StoreError("invalid pending completion proof")
            else:
                self.get(era, vault_key=vault_key)

        destroyed_now: List[int] = []
        for era in eras_to_prune:
            path = self._era_path(era)
            # Two-phase tombstone: persist a pending marker and its vault-key proof before
            # touching the file so a crash cannot leave a deleted era unrecorded; only record
            # destroyed after the zero-overwrite and removal succeed. A failed deletion stays
            # pending: get/put refuse it and a later prune retries the physical destruction.
            if era not in self._pending:
                self._pending.add(era)
                self._pending_proofs[era] = _pending_proof(vault_key, era)
                try:
                    self._save_index()
                except StoreError:
                    self._pending.discard(era)
                    self._pending_proofs.pop(era, None)
                    raise
            try:
                if os.path.lexists(path):
                    with _open_regular_file(path, os.O_RDWR) as f:
                        size = os.fstat(f.fileno()).st_size
                        f.seek(0)
                        # Overwrite with zeros before deletion
                        f.write(b"\x00" * size)
                        f.flush()
                        os.fsync(f.fileno())
                    os.remove(path)
            except FileNotFoundError:
                pass
            except Exception as exc:
                raise StoreError("failed to delete era file") from exc
            self._destroyed.add(era)
            self._pending.discard(era)
            self._pending_proofs.pop(era, None)
            try:
                self._save_index()
            except StoreError:
                self._destroyed.discard(era)
                self._pending.add(era)
                self._pending_proofs[era] = _pending_proof(vault_key, era)
                raise
            destroyed_now.append(era)

        return sorted(destroyed_now)
