import os
import json
import hashlib
from typing import List, Dict

import device_nonce as D


def _load_root(rootdir: str) -> dict:
    """Load root.json; raise if missing or malformed."""
    path = os.path.join(rootdir, "root.json")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def verify_shards(rootdir: str, shard_dirs: List[str], now=None) -> Dict:
    """
    Verify shards with device binding.

    Returns a dict:
        {
            "ok": bool,
            "present": int,
            "distinct_devices": int,
            "k": int,
            "devices": [str],
            "reasons": [str],
        }
    """
    reasons: List[str] = []
    present = 0
    devices: List[str] = []

    # Load root data
    try:
        root = _load_root(rootdir)
    except Exception as exc:
        # Fatal – cannot continue without root
        return {
            "ok": False,
            "present": 0,
            "distinct_devices": 0,
            "k": 0,
            "devices": [],
            "reasons": [f"cannot load root.json: {exc}"],
        }

    commitments: List[str] = root.get("commitments", [])
    k: int = root.get("k", 0)
    revoked = set(root.get("revoked") or [])

    for shard_dir in shard_dirs:
        # 1. commitment enrollment
        try:
            commit_path = os.path.join(shard_dir, "commitment.txt")
            with open(commit_path, "r", encoding="utf-8") as f:
                commit = f.read().strip()
        except Exception as exc:
            reasons.append(f"cannot read commitment.txt in {shard_dir}: {exc}")
            continue

        if commit not in commitments:
            reasons.append("commitment is not enrolled")
            continue

        # 2. shard integrity
        try:
            shard_bin_path = os.path.join(shard_dir, "shard.bin")
            with open(shard_bin_path, "rb") as f:
                shard_bytes = f.read()
            actual_commit = hashlib.sha256(shard_bytes).hexdigest()
        except Exception as exc:
            reasons.append(f"cannot read shard.bin in {shard_dir}: {exc}")
            continue

        if actual_commit != commit.lower():
            reasons.append("shard integrity mismatch")
            continue

        # 3. device proof
        try:
            if now is not None:
                proof = D.verify_proof(rootdir, shard_dir, now=now)
            else:
                proof = D.verify_proof(rootdir, shard_dir)
        except Exception as exc:
            # Unexpected error from proof verification
            reasons.append(f"device proof verification error: {exc}")
            continue

        if not proof.get("ok", False):
            # Use the first proof reason if available
            proof_reasons = proof.get("reasons", [])
            if proof_reasons:
                reasons.append(f"device not proven ({proof_reasons[0]})")
            else:
                reasons.append("device not proven")
            continue

        # 4. revocation: a valid proof from a device the operator has withdrawn does not count.
        if proof.get("device") in revoked:
            reasons.append(f"device {proof.get('device')} is revoked in the root")
            continue

        # All checks passed
        present += 1
        devices.append(proof.get("device"))

    distinct_devices = len(set(devices))

    ok = present >= k and distinct_devices >= k
    if not ok:
        if present < k:
            reasons.append(f"present shards {present} less than required k={k}")
        if distinct_devices < k:
            reasons.append(f"distinct devices {distinct_devices} less than required k={k}")

    return {
        "ok": ok,
        "present": present,
        "distinct_devices": distinct_devices,
        "k": k,
        "devices": devices,
        "reasons": reasons,
    }
