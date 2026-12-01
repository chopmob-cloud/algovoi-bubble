"""Reference implementation of attested restore — cache only, never shipped from here.

Joins the two halves that already existed separately: device attestation (who holds the share) and
sealing (what the share can reconstruct). The join is where the second factor becomes real.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile

import device_binding as B
import device_nonce as DN
import sats_seal as L
import shard_seal as SS

KDF_N = 2 ** 12


class AttestationError(ValueError):
    """Raised when a restore is refused: attestation, integrity, or key mismatch."""


def _fingerprint(pub) -> str:
    return hashlib.sha256(pub.public_bytes(
        encoding=L.ser.Encoding.DER,
        format=L.ser.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def _pub_from_pem_text(text: str):
    handle, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as fh:
            fh.write(text)
        return L.load_pub(path)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _priv_from_pem_bytes(pem: bytes):
    handle, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(handle, "wb") as fh:
            fh.write(pem)
        return L.load_priv(path)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _load_root(rootdir: str) -> dict:
    with open(os.path.join(rootdir, "root.json"), "r", encoding="utf-8") as fh:
        return json.load(fh)


def _dir_admits(root: dict, shard_dir: str, now) -> tuple[bool, str, str | None]:
    """One directory, one verdict — the same four checks verify_shards makes, kept separate so the
    bytes that enter the combiner are exactly the bytes that were proven."""
    try:
        with open(os.path.join(shard_dir, "commitment.txt"), "r", encoding="utf-8") as fh:
            commitment = fh.read().strip()
        with open(os.path.join(shard_dir, "shard.bin"), "rb") as fh:
            shard_bytes = fh.read()
    except OSError as exc:
        return False, "cannot read shard material: %s" % exc, None
    if commitment not in (root.get("commitments") or []):
        return False, "commitment is not enrolled", None
    if hashlib.sha256(shard_bytes).hexdigest() != commitment.lower():
        return False, "shard integrity mismatch", None
    proof = DN.verify_proof(root["__rootdir__"], shard_dir, now=now) if now is not None \
        else DN.verify_proof(root["__rootdir__"], shard_dir)
    if not proof.get("ok"):
        reason = (proof.get("reasons") or ["device not proven"])[0]
        return False, "device not proven (%s)" % reason, None
    device = proof.get("device")
    if device in set(root.get("revoked") or []):
        return False, "device %s is revoked in the root" % device, None
    return True, "", device


def restore_attested(rootdir: str, blob_path: str, device_dirs: list, passphrase: str,
                     *, now=None, kdf_n: int = KDF_N) -> dict:
    verdict = B.verify_shards(rootdir, device_dirs, now=now)
    if not verdict.get("ok"):
        raise AttestationError("; ".join(verdict.get("reasons") or ["attestation failed"]))

    root = _load_root(rootdir)
    root["__rootdir__"] = rootdir
    k = int(root.get("k", 0))

    used_dirs: list = []
    devices: list = []
    shard_bytes: list = []
    refused: list = []
    for shard_dir in device_dirs:
        ok, reason, device = _dir_admits(root, shard_dir, now)
        if not ok or device in devices:
            refused.append(reason or "device already used")
            continue
        with open(os.path.join(shard_dir, "shard.bin"), "rb") as fh:
            shard_bytes.append(fh.read())
        used_dirs.append(shard_dir)
        devices.append(device)

    if len(shard_bytes) < k:
        raise AttestationError("only %d attested shard(s) usable, need k=%d (%s)"
                               % (len(shard_bytes), k, "; ".join(refused) or "no reason given"))

    try:
        with open(blob_path, "rb") as fh:
            blob = fh.read()
    except OSError as exc:
        raise AttestationError("cannot read recovery blob: %s" % exc) from exc

    try:
        priv_pem = SS.restore(shard_bytes, passphrase, blob, kdf_n=kdf_n)
    except SS.SealError as exc:
        raise AttestationError("cannot restore from these shards: %s" % exc) from exc

    signer = _fingerprint(_priv_from_pem_bytes(priv_pem).public_key())
    expected = _fingerprint(_pub_from_pem_text(root["pub_pem"]))
    if signer != expected:
        raise AttestationError("restored key does not match the root's operator key")

    # The proof is spent only once the restore has actually succeeded.
    for shard_dir in used_dirs:
        challenge = os.path.join(shard_dir, "challenge.json")
        if os.path.isfile(challenge):
            os.replace(challenge, challenge + ".used")

    return {
        "ok": True,
        "priv_pem": priv_pem,
        "signer": signer,
        "devices": devices,
        "used_dirs": used_dirs,
        "shards_used": len(shard_bytes),
        "k": k,
    }
