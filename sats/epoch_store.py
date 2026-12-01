import os
import json
from dataclasses import dataclass
from typing import List

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class StoreError(ValueError):
    """Unified error type for all store‑related problems."""


@dataclass
class EpochStore:
    root: str
    window: int  # must be >= 1

    def __post_init__(self) -> None:
        if not isinstance(self.window, int) or self.window < 1:
            raise StoreError("window must be >= 1")
        os.makedirs(self.root, exist_ok=True)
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
        except FileNotFoundError:
            self._destroyed = set()
        except Exception as exc:
            raise StoreError("Failed to load index") from exc

    def _save_index(self) -> None:
        tmp = self._index_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump({"destroyed": sorted(self._destroyed)}, f)
            os.replace(tmp, self._index_path)
        except Exception as exc:
            raise StoreError("Failed to save index") from exc

    # --------------------------------------------------------------------- #
    # Helpers
    # --------------------------------------------------------------------- #
    def _era_path(self, era: int) -> str:
        return os.path.join(self.root, f"{era:012d}")

    def _ensure_valid_era(self, era: int) -> None:
        if not isinstance(era, int) or era <= 0:
            raise StoreError("era must be a positive integer")

    # --------------------------------------------------------------------- #
    # Public API
    # --------------------------------------------------------------------- #
    def eras(self) -> List[int]:
        """Return sorted list of eras that are currently stored (not destroyed)."""
        eras = []
        for name in os.listdir(self.root):
            if name == "index.json":
                continue
            try:
                era = int(name)
            except ValueError:
                continue
            if era not in self._destroyed:
                eras.append(era)
        return sorted(eras)

    def put(self, era: int, key: bytes, *, vault_key: bytes) -> None:
        """Store a new era key encrypted with the vault key."""
        self._ensure_valid_era(era)

        if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
            raise StoreError("key must be exactly 32 bytes")
        if era in self._destroyed:
            raise StoreError("cannot resurrect a destroyed era")
        path = self._era_path(era)
        if os.path.exists(path):
            raise StoreError("era already stored")

        # Encrypt with AES‑GCM, random nonce, era as AAD
        aesgcm = AESGCM(vault_key)
        nonce = os.urandom(12)
        aad = era.to_bytes(8, "big")
        ciphertext = aesgcm.encrypt(nonce, key, aad)
        data = nonce + ciphertext

        # Atomic write
        tmp = path + ".tmp"
        try:
            with open(tmp, "wb") as f:
                f.write(data)
            os.replace(tmp, path)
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

        if era in self._destroyed:
            raise StoreError("era has been destroyed")
        if current is not None:
            if era <= current - self.window:
                raise StoreError("era outside retained window")

        path = self._era_path(era)
        if not os.path.exists(path):
            raise StoreError("unknown era")

        try:
            with open(path, "rb") as f:
                data = f.read()
            if len(data) < 12:
                raise StoreError("corrupt era file")
            nonce = data[:12]
            ciphertext = data[12:]

            aesgcm = AESGCM(vault_key)
            aad = era.to_bytes(8, "big")
            key = aesgcm.decrypt(nonce, ciphertext, aad)
            if len(key) != 32:
                raise StoreError("decrypted key has invalid length")
            return key
        except Exception as exc:
            raise StoreError("decryption failed") from exc

    def prune(self, current: int, *, vault_key: bytes) -> List[int]:
        """
        Destroy all eras <= current - window.
        Returns the list of eras that were destroyed by this call.
        """
        if not isinstance(current, int) or current < 0:
            raise StoreError("invalid current value")

        threshold = current - self.window
        if threshold < 0:
            return []  # nothing to prune

        destroyed_now: List[int] = []
        for era in self.eras():
            if era <= threshold:
                path = self._era_path(era)
                try:
                    size = os.path.getsize(path)
                    # Overwrite with zeros before deletion
                    with open(path, "r+b") as f:
                        f.write(b"\x00" * size)
                    os.remove(path)
                except FileNotFoundError:
                    pass
                except Exception as exc:
                    raise StoreError("failed to delete era file") from exc
                self._destroyed.add(era)
                destroyed_now.append(era)

        if destroyed_now:
            self._save_index()
        return sorted(destroyed_now)
