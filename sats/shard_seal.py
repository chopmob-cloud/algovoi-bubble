KDF_VERSION = 2
KDF_N = 2 ** 16
LEGACY_KDF_N = 2 ** 14
LOG2_MIN, LOG2_MAX = 10, 18

class SealError(ValueError):
    """Raised for any validation or cryptographic failure in seal/restore."""
    pass


import os
import hashlib
from typing import List, Dict, Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# provided Shamir share utilities
import shards  # type: ignore


def _validate_passphrase(passphrase: Any) -> None:
    if not isinstance(passphrase, str) or passphrase == "":
        raise SealError("passphrase must be a non‑empty string")


def _validate_n_k(n: Any, k: Any) -> None:
    if not isinstance(n, int) or not isinstance(k, int):
        raise SealError("n and k must be integers")
    if n <= 0 or n > 255:
        raise SealError("n must be in 1..255")
    if k < 2:
        raise SealError("k must be at least 2")
    if n < k:
        raise SealError("n must be >= k")


def _validate_priv_pem(priv_pem: Any) -> None:
    if not isinstance(priv_pem, (bytes, bytearray)):
        raise SealError("priv_pem must be bytes")
    marker = b"-----BEGIN " + b"PRIVATE KEY-----"
    if marker not in priv_pem:
        raise SealError("priv_pem does not contain a PEM private‑key header")


def _derive_kek(passphrase: str, salt: bytes, kdf_n: int) -> bytes:
    # scrypt parameters: r=8, p=1, dklen=32.
    # OpenSSL caps scrypt at 32 MiB by default, so 2**16 (64 MiB) needs an explicit maxmem —
    # without it hashlib raises "memory limit exceeded" and the new envelope can never be sealed.
    return hashlib.scrypt(
        password=passphrase.encode("utf-8"),
        salt=salt,
        n=kdf_n,
        r=8,
        p=1,
        dklen=32,
        maxmem=128 * 8 * kdf_n + (16 << 20),
    )


def seal(priv_pem: bytes, passphrase: str, n: int, k: int, *, version: int = KDF_VERSION,
         kdf_n: int | None = None) -> Dict[str, Any]:
    """
    Seal a PEM private key using a passphrase and Shamir secret sharing.

    Returns a dict with keys: blob, shards, salt, n, k, algo.
    """
    # ---- validation -------------------------------------------------
    _validate_passphrase(passphrase)
    _validate_n_k(n, k)
    _validate_priv_pem(priv_pem)

    if version not in (1, 2):
        raise SealError(f"unsupported envelope version {version!r}")
    want = LEGACY_KDF_N if version == 1 else KDF_N
    if kdf_n is None:
        kdf_n = want
    if version == 1 and kdf_n != LEGACY_KDF_N:
        raise SealError("envelope version 1 implies scrypt n=%d; %d cannot be recorded" % (LEGACY_KDF_N, kdf_n))
    if kdf_n < 2 ** LOG2_MIN or kdf_n > 2 ** LOG2_MAX or (kdf_n & (kdf_n - 1)):
        raise SealError("kdf_n must be a power of two in 2**%d..2**%d" % (LOG2_MIN, LOG2_MAX))
    # ---- generate random material ------------------------------------
    salt = os.urandom(16)                     # 16‑byte salt for scrypt
    kek = _derive_kek(passphrase, salt, kdf_n)

    # encrypt the private key directly with the KEK (AES‑256‑GCM)
    nonce = os.urandom(12)                    # 12‑byte GCM nonce
    aesgcm = AESGCM(kek)
    ciphertext = aesgcm.encrypt(nonce, priv_pem, None)  # includes 16‑byte tag

    # blob layout v1: version(1) | salt(16) | nonce(12) | ciphertext
    # blob layout v2: version(1) | log2(kdf_n)(1) | salt(16) | nonce(12) | ciphertext
    # v2 states its own derivation cost, so the parameters travel with the material.
    if version == 1:
        blob = b"\x01" + salt + nonce + ciphertext
    else:
        blob = b"\x02" + bytes([kdf_n.bit_length() - 1]) + salt + nonce + ciphertext

    # ---- split the blob into Shamir shares -------------------------
    split_result = shards.split(blob, n, k)
    shard_list = split_result["shards"]

    # ---- final dict -------------------------------------------------
    return {
        "blob": blob,
        "shards": shard_list,
        "salt": salt,
        "n": n,
        "k": k,
        "algo": "AES-256-GCM",
        "version": version,
        "kdf_n": kdf_n,
    }


def _validate_shards(shard_bytes: List[bytes], n_expected: int | None = None) -> None:
    """
    Validate shard indices: each shard must start with a unique index byte in 1..n.
    Optionally enforce that the maximum index does not exceed n_expected.
    """
    if not isinstance(shard_bytes, list) or len(shard_bytes) == 0:
        raise SealError("shards must be a non‑empty list")

    seen = set()
    max_index = 0
    for shard in shard_bytes:
        if not isinstance(shard, (bytes, bytearray)) or len(shard) == 0:
            raise SealError("each shard must be non‑empty bytes")
        idx = shard[0]
        if not (1 <= idx <= 255):
            raise SealError("shard index out of range")
        if idx in seen:
            raise SealError("duplicate shard indices")
        seen.add(idx)
        if idx > max_index:
            max_index = idx

    if n_expected is not None and max_index > n_expected:
        raise SealError("shard index exceeds declared n")


def _header_length(version: bytes) -> int:
    return 1 + 16 + 12 if version == b"" else 2 + 16 + 12


def restore(shards_list: List[bytes], passphrase: str, blob: bytes, *, kdf_n: int | None = None) -> bytes:
    """
    Reconstruct the original PEM private key from at least k shards and the passphrase.
    """
    # ---- validation -------------------------------------------------
    _validate_passphrase(passphrase)

    if not isinstance(shards_list, list) or len(shards_list) == 0:
        raise SealError("shards list must be non‑empty")

    # Validate indices (uniqueness, range). We don't know n, so just check 1..255.
    _validate_shards(shards_list)

    # ---- combine shards to recover the blob -------------------------
    try:
        combined_blob = shards.combine(shards_list, k=len(shards_list))
    except Exception as exc:
        raise SealError(f"failed to combine shards: {exc}") from exc

    # ---- parse the blob ---------------------------------------------
    if not isinstance(combined_blob, (bytes, bytearray)):
        raise SealError("combined blob is not bytes")

    version = combined_blob[0:1]
    if version not in (b"\x01", b"\x02"):
        raise SealError("unsupported blob version")

    offset = 1 if version == b"\x01" else 2
    if len(combined_blob) < offset + 16 + 12 + 16:  # version+params, salt, nonce, GCM tag
        raise SealError("combined blob is too short")

    if version == b"\x01":
        implied_n = LEGACY_KDF_N
    else:
        log2 = combined_blob[1]
        if log2 < LOG2_MIN or log2 > LOG2_MAX:
            raise SealError("blob declares an unsupported scrypt parameter (log2=%d)" % log2)
        implied_n = 2 ** log2

    if kdf_n is not None and kdf_n != implied_n:
        raise SealError("kdf_n %d does not match blob version %d (which implies %d)"
                        % (kdf_n, version[0], implied_n))
    kdf_n = implied_n

    salt = combined_blob[offset:offset + 16]
    nonce = combined_blob[offset + 16:offset + 28]
    ciphertext = combined_blob[offset + 28:]

    # ---- derive KEK and decrypt --------------------------------------
    try:
        kek = _derive_kek(passphrase, salt, kdf_n)
        aesgcm = AESGCM(kek)
        priv_pem = aesgcm.decrypt(nonce, ciphertext, None)
    except Exception as exc:
        raise SealError("decryption failed (wrong passphrase or corrupted data)") from exc

    # ---- final sanity check -----------------------------------------
    # Ensure the recovered PEM still contains the expected header.
    marker = b"-----BEGIN " + b"PRIVATE KEY-----"
    if marker not in priv_pem:
        raise SealError("recovered data does not contain a PEM header")

    return priv_pem
