import os
import json
import shutil

import shards as S
import constellation as C
import device_binding as DB
import device_nonce as D


def _load_root(rootdir: str) -> dict:
    with open(os.path.join(rootdir, "root.json"), "r", encoding="utf-8") as f:
        return json.load(f)


def rotate(rootdir, shard_dirs, operator_priv_path, out_dir):
    """
    Re‑share the existing secret without re‑keying.
    """
    root = _load_root(rootdir)
    k = root["k"]
    n = root["n"]
    devices = root["devices"]
    commitments = root["commitments"]
    revoked = set(root.get("revoked") or [])

    # Gather at least k *proven* shards
    proven_shards = []
    for d in shard_dirs:
        # commitment enrollment & integrity
        try:
            with open(os.path.join(d, "commitment.txt"), "r", encoding="utf-8") as f:
                commit = f.read().strip()
            if commit not in commitments:
                continue
            with open(os.path.join(d, "shard.bin"), "rb") as f:
                shard_bytes = f.read()
            if S.shard_commitment(shard_bytes) != commit.lower():
                continue
        except Exception:
            continue

        # device proof
        proof = D.verify_proof(rootdir, d)
        if not proof.get("ok"):
            continue
        dev = proof.get("device")
        if dev in revoked:
            continue

        proven_shards.append(shard_bytes)
        if len(proven_shards) == k:
            break

    if len(proven_shards) < k:
        raise ValueError("fewer than k valid shards supplied")

    # Reconstruct secret (in‑memory only)
    secret = S.combine(proven_shards, k)

    # Split again with same parameters
    new_parts = S.split(secret, n, k)
    new_shards = new_parts["shards"]
    new_commitments = new_parts["commitments"]

    # Write new shards
    shards_out = os.path.join(out_dir, "shards")
    for i, shard_bytes in enumerate(new_shards):
        shard_dir = os.path.join(shards_out, f"shard-{i}")
        os.makedirs(shard_dir, exist_ok=True)
        with open(os.path.join(shard_dir, "shard.bin"), "wb") as f:
            f.write(shard_bytes)
        with open(os.path.join(shard_dir, "commitment.txt"), "w", encoding="utf-8") as f:
            f.write(new_commitments[i] + "\n")
        with open(os.path.join(shard_dir, "device.txt"), "w", encoding="utf-8") as f:
            f.write(devices[i] + "\n")

    # New root
    new_root = dict(root)
    new_root["version"] = root["version"] + 1
    new_root["commitments"] = new_commitments

    pub = C.publish(out_dir, new_root, operator_priv_path)
    return {
        "ok": True,
        "version": new_root["version"],
        "devices": new_root["devices"],
        "commitments": new_root["commitments"],
        "root_sha256": pub["root_sha256"],
    }


def revoke(rootdir, device, operator_priv_path):
    """
    Revoke a device, publishing a new root in‑place.
    """
    root = _load_root(rootdir)
    devices = root.get("devices", [])
    if device not in devices:
        raise ValueError("device not enrolled")
    revoked = set(root.get("revoked") or [])
    if device in revoked:
        raise ValueError("device already revoked")

    new_revoked = list(revoked | {device})
    live_devices = [d for d in set(devices) if d not in new_revoked]
    if len(live_devices) < root["k"]:
        raise ValueError("revocation would leave fewer than k live devices")

    new_root = dict(root)
    new_root["revoked"] = new_revoked
    new_root["version"] = root["version"] + 1

    C.publish(rootdir, new_root, operator_priv_path)

    return {
        "ok": True,
        "revoked": new_root["revoked"],
        "live_devices": len(live_devices),
    }
