"""Recovery drill: destroy the operator key, rebuild it from k shares and a passphrase, verify.

The lane produced a version of this that monkey-patched `os.remove` for the whole process and
unpacked `shard_seal.seal()`'s dict as a tuple. Rewritten here: three short steps, no global state,
no writes until the key has actually been restored.
"""

from __future__ import annotations

import hashlib
import os

import attested_restore
import bubble_sign
import shard_seal


class DrillError(ValueError):
    """Raised for unrecoverable pre-conditions."""


def _write_private(path: str, data: bytes) -> None:
    """Create the file 0600 in the same call that writes it."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    if os.name == "posix":
        os.chmod(path, 0o600)


def _verdict(ok=False, restored=False, verified=False, signer="", used=0, reasons=None):
    return {"ok": ok, "restored": restored, "verified": verified,
            "signer": signer, "shards_used": used, "reasons": list(reasons or [])}


def run(bubble_dir: str, vault_dir: str, passphrase: str, *, n: int = 5, k: int = 3,
        kdf_n: int = 2 ** 12, restore_only: bool = False, rootdir: str | None = None,
        device_dirs: list | None = None) -> dict:
    """Seal, destroy, restore, sign, verify — or restore-only after a real wipe.

    With `rootdir` and `device_dirs` the key is reconstructed through `attested_restore`, so the drill
    demands k distinct live devices before it will rebuild anything.
    """
    priv_path = os.path.join(vault_dir, "key.priv.pem")
    blob_path = os.path.join(vault_dir, "key.blob")
    shard_dir = os.path.join(vault_dir, "shards")
    pub_path = os.path.join(bubble_dir, "key.pub.pem")
    reasons: list[str] = []

    attested = rootdir is not None or device_dirs is not None
    if attested:
        if rootdir is None:
            return _verdict(reasons=["device directories supplied without a root directory"])
        if not device_dirs:
            return _verdict(reasons=["attestation requested but no device directories were supplied"])

    original = None
    if not restore_only:
        if not os.path.isfile(priv_path):
            raise DrillError("private key not found at " + priv_path)
        with open(priv_path, "rb") as fh:
            original = fh.read()

        try:
            sealed = shard_seal.seal(original, passphrase, n, k, kdf_n=kdf_n)
        except shard_seal.SealError as exc:
            return _verdict(reasons=["seal: " + str(exc)])

        os.makedirs(shard_dir, exist_ok=True)
        for name in os.listdir(shard_dir):
            if name.endswith(".share"):
                os.remove(os.path.join(shard_dir, name))
        _write_private(blob_path, sealed["blob"])
        for i, shard in enumerate(sealed["shards"], start=1):
            _write_private(os.path.join(shard_dir, "%02d.share" % i), shard)

        # The drill is worthless if the key is still there.
        os.remove(priv_path)

    if not os.path.isfile(blob_path) or (not attested and not os.path.isdir(shard_dir)):
        return _verdict(reasons=["no recovery material in " + vault_dir])

    if attested:
        try:
            result = attested_restore.restore_attested(
                rootdir, blob_path, list(device_dirs), passphrase, kdf_n=kdf_n)
        except attested_restore.AttestationError as exc:
            return _verdict(reasons=["attestation: " + str(exc)])
        restored_bytes = result["priv_pem"]
        used = int(result["shards_used"])
    else:
        available = sorted(os.path.join(shard_dir, f) for f in os.listdir(shard_dir) if f.endswith(".share"))
        if len(available) < k:
            return _verdict(reasons=["%d shard(s) available, need %d" % (len(available), k)])

        with open(blob_path, "rb") as fh:
            blob = fh.read()
        shards = []
        for path in available[:k]:
            with open(path, "rb") as fh:
                shards.append(fh.read())

        try:
            restored_bytes = shard_seal.restore(shards, passphrase, blob, kdf_n=kdf_n)
        except shard_seal.SealError as exc:
            return _verdict(used=len(shards), reasons=["seal: " + str(exc)])
        used = len(shards)

    if original is not None and restored_bytes != original:
        return _verdict(restored=True, used=used,
                        reasons=["restored key differs from the destroyed key"])

    _write_private(priv_path, restored_bytes)

    with open(pub_path, "rb") as fh:
        signer = hashlib.sha256(fh.read()).hexdigest()

    try:
        bubble_sign.sign_manifest(bubble_dir, priv_path)
        verdict = bubble_sign.verify_manifest(bubble_dir, pub_path)
    except Exception as exc:  # noqa: BLE001 - reported, never raised to the caller
        return _verdict(restored=True, signer=signer, used=used,
                        reasons=["sign/verify failed: " + str(exc)])

    if not verdict.get("ok"):
        reasons.extend(verdict.get("reasons") or ["manifest did not verify"])
        return _verdict(restored=True, signer=signer, used=used, reasons=reasons)

    return _verdict(ok=True, restored=True, verified=True, signer=signer, used=used)
