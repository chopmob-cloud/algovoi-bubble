# SPDX-License-Identifier: Apache-2.0
import os

import sats_domain as D
from typing import Dict, List

import sats_seal as L
def operator_key_path() -> str:
    """Where the operator signing key lives. Outside the tree by contract; override with SATS_KEY_PATH."""
    override = os.environ.get("SATS_KEY_PATH")
    if override is not None:
        return override
    return os.path.join(os.path.expanduser("~"), "sats-custody", "key.priv.pem")


def load_operator_key(path: str | None = None):
    """Custody-checked load. Refuses a key that resolves inside the shipped tree."""
    import sats_custody as CU
    chosen = operator_key_path() if path is None else path
    # load_signing_key performs the custody checks on the resolved path and rechecks the
    # opened descriptor, so a key path or symlink swapped before the read is refused.
    return CU.load_signing_key(chosen, CU.default_work_tree())


def sign_manifest(bubble_dir: str, operator_priv_path: str) -> dict:
    """
    Sign the raw bytes of ``manifest.json`` inside *bubble_dir* using the private key at
    *operator_priv_path*.

    Returns a dict with keys:
        ok (bool) – always True on success,
        sig_path (str) – path to the written signature file,
        bytes_signed (int) – number of domain-framed bytes signed (including MAGIC, tag length and tag).

    Raises ValueError if ``manifest.json`` does not exist.
    """
    manifest_path = os.path.join(bubble_dir, "manifest.json")
    if not os.path.isfile(manifest_path):
        raise ValueError("manifest.json not found")

    # Read the manifest exactly as stored on disk
    with open(manifest_path, "rb") as fh:
        manifest_bytes = fh.read()

    # The signature covers the domain-framed payload, not only the manifest bytes.
    framed = D._framed_data("manifest", manifest_bytes)

    # Load private key and sign
    priv_key = load_operator_key(operator_priv_path)
    signature = D.sign(priv_key, "manifest", manifest_bytes)  # domain-tagged bytes

    # Write hex‑encoded signature
    sig_path = os.path.join(bubble_dir, "manifest.sig")
    with open(sig_path, "w", encoding="utf-8") as fh:
        fh.write(signature.hex())

    return {
        "ok": True,
        "sig_path": sig_path,
        "bytes_signed": len(framed),
    }


def verify_manifest(bubble_dir: str, operator_pub_path: str, *, allow_legacy: bool = False) -> dict:
    """
    Verify that ``manifest.json`` in *bubble_dir* is signed by the public key at
    *operator_pub_path*.

    Domain-separated signatures are required by default. ``allow_legacy=True`` accepts an
    untagged pre-E2 signature explicitly; callers must not enable it for new manifests.

    Returns a dict with keys:
        ok (bool) – True only if a signature exists and verification succeeds,
        reasons (list of str) – explanations for failure,
        signed (bool) – True if a signature file is present.
    """
    manifest_path = os.path.join(bubble_dir, "manifest.json")
    sig_path = os.path.join(bubble_dir, "manifest.sig")

    reasons: List[str] = []
    signed = os.path.isfile(sig_path)

    # Check manifest existence
    if not os.path.isfile(manifest_path):
        reasons.append("manifest.json missing")
        return {"ok": False, "reasons": reasons, "signed": signed}

    # Load manifest bytes
    with open(manifest_path, "rb") as fh:
        manifest_bytes = fh.read()

    if not signed:
        reasons.append("manifest signature missing")
        return {"ok": False, "reasons": reasons, "signed": False}

    # Read and decode signature
    try:
        with open(sig_path, "r", encoding="utf-8") as fh:
            sig_hex = fh.read().strip()
        signature = bytes.fromhex(sig_hex)
    except Exception:
        reasons.append("signature not hex")
        return {"ok": False, "reasons": reasons, "signed": True}

    # Verify signature
    try:
        pub_key = L.load_pub(operator_pub_path)
    except Exception as exc:
        reasons.append(f"public key load failed: {exc}")
        return {"ok": False, "reasons": reasons, "signed": signed}
    try:
        verified = D.verify(pub_key, "manifest", manifest_bytes, signature)
        if not verified and allow_legacy:
            # Explicit opt-in only: pre-E2 manifests carried an untagged signature. Accepting
            # this by default would let a signature from another domain stand as a manifest seal.
            try:
                pub_key.verify(signature, manifest_bytes)
                verified = True
            except Exception:
                verified = False
        if not verified:
            reasons.append("signature verification failed")
    except Exception as exc:
        reasons.append(f"signature verification failed: {exc}")

    ok = signed and not reasons
    return {"ok": ok, "reasons": reasons, "signed": signed}
