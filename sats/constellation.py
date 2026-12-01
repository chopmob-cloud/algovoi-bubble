import os

import sats_domain as D
import json
import hashlib
import time
from typing import List, Dict

import sats_seal as L
import shards as S
def operator_key_path() -> str:
    """Where the operator signing key lives. Outside the tree by contract; override with SATS_KEY_PATH."""
    import os as _os
    return _os.environ.get("SATS_KEY_PATH") or _os.path.join(
        _os.path.expanduser("~"), "sats-custody", "key.priv.pem")


def load_operator_key(path: str | None = None):
    """Custody-checked load. Refuses a key that resolves inside the shipped tree."""
    import sats_custody as CU
    chosen = path or operator_key_path()
    CU.assert_operator_key(chosen)
    return L.load_priv(chosen)


def _canonical_bytes(obj) -> bytes:
    """Return canonical JSON bytes (sorted keys, no spaces)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def publish(dest: str, root: dict, signer_priv: str) -> dict:
    """
    Publish the root bubble.

    Writes:
        dest/root.json          – canonical JSON of root
        dest/root.sig           – hex ML‑DSA signature over root.json bytes
        dest/operator.pub.pem   – PEM of the signer's public key
    Returns {"ok": True, "root_sha256": <hex>}.
    Raises ValueError if the device map does not contain at least k distinct devices.
    """
    # Ensure destination exists
    os.makedirs(dest, exist_ok=True)

    # Verify distinct devices >= k, counting only devices the operator has not withdrawn
    revoked = set(root.get("revoked") or [])
    live_devices = [d for d in set(root.get("devices", [])) if d not in revoked]
    if len(live_devices) < root.get("k", 0):
        raise ValueError("device map contains fewer distinct devices than threshold k")

    # Write root.json (canonical)
    root_path = os.path.join(dest, "root.json")
    root_bytes = _canonical_bytes(root)
    with open(root_path, "wb") as f:
        f.write(root_bytes)

    # Sign root.json with the operator's private key
    priv_key = load_operator_key(signer_priv)
    sig_bytes = D.sign(priv_key, "root", root_bytes)
    sig_hex = sig_bytes.hex()
    sig_path = os.path.join(dest, "root.sig")
    with open(sig_path, "w", encoding="utf-8") as f:
        f.write(sig_hex)

    # Write operator public key
    pub_key = priv_key.public_key()
    pub_pem = pub_key.public_bytes(
        encoding=L.ser.Encoding.PEM,
        format=L.ser.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    op_pub_path = os.path.join(dest, "operator.pub.pem")
    with open(op_pub_path, "w", encoding="utf-8") as f:
        f.write(pub_pem)

    root_sha256 = hashlib.sha256(root_bytes).hexdigest()
    return {"ok": True, "root_sha256": root_sha256}


def _load_root(dest: str) -> dict:
    """Load and return the root JSON dict; raise if missing."""
    path = os.path.join(dest, "root.json")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _load_operator_pub(dest: str):
    """Load the operator public key."""
    path = os.path.join(dest, "operator.pub.pem")
    return L.load_pub(path)


def verify(dest: str, shard_dirs: List[str]) -> dict:
    """
    Verify the root signature and count valid shards.

    Returns dict with keys:
        ok (bool), present (int), k (int), distinct_devices (int), reasons (list[str])
    """
    reasons = []
    ok = True

    # Load root and operator public key
    try:
        root = _load_root(dest)
    except Exception as exc:
        return {"ok": False, "present": 0, "k": 0, "distinct_devices": 0,
                "reasons": [f"failed to load root: {exc}"]}

    try:
        op_pub = _load_operator_pub(dest)
    except Exception as exc:
        reasons.append(f"failed to load operator public key: {exc}")
        ok = False

    # Verify root signature
    try:
        sig_path = os.path.join(dest, "root.sig")
        sig_hex = open(sig_path, "r", encoding="utf-8").read().strip()
        sig_bytes = bytes.fromhex(sig_hex)
        root_bytes = _canonical_bytes(root)
        if not D.verify(op_pub, "root", root_bytes, sig_bytes):
            op_pub.verify(sig_bytes, root_bytes)  # legacy root, raises if invalid
    except Exception as exc:
        reasons.append(f"root signature verification failed: {exc}")
        ok = False

    # A v2 root enrols a device key per device. From then on `device.txt` is a claim, not proof:
    # delegate the count to device_binding, which requires a valid challenge response per shard.
    if root.get("device_keys"):
        import device_binding

        merged = device_binding.verify_shards(dest, shard_dirs)
        if not ok:
            merged["ok"] = False
            merged["reasons"] = reasons + merged["reasons"]
        return merged

    # Prepare lookup structures
    commitments = root.get("commitments", [])
    devices_map = root.get("devices", [])
    k = root.get("k", 0)

    present = 0
    distinct_devices_set = set()

    for d in shard_dirs:
        try:
            shard_path = os.path.join(d, "shard.bin")
            commit_path = os.path.join(d, "commitment.txt")
            device_path = os.path.join(d, "device.txt")

            shard_bytes = open(shard_path, "rb").read()
            commit_str = open(commit_path, "r", encoding="utf-8").read().strip()
            device_str = open(device_path, "r", encoding="utf-8").read().strip()

            # Commitment must be listed in root
            if commit_str not in commitments:
                reasons.append(f"shard {d} commitment not in root")
                continue
            idx = commitments.index(commit_str)

            # Device must match root mapping
            expected_device = devices_map[idx]
            if device_str != expected_device:
                reasons.append(f"shard {d} device mismatch (got {device_str}, expected {expected_device})")
                continue

            # Verify shard integrity
            if not S.verify_shard(shard_bytes, commit_str):
                reasons.append(f"shard {d} failed commitment verification")
                continue

            # Passed all checks
            present += 1
            distinct_devices_set.add(device_str)
        except Exception as exc:
            reasons.append(f"error processing shard {d}: {exc}")

    distinct_devices = len(distinct_devices_set)

    if present < k:
        ok = False
        reasons.append(f"present shards {present} less than required k={k}")
    if distinct_devices < k:
        ok = False
        reasons.append(f"distinct devices {distinct_devices} less than required k={k}")

    return {
        "ok": ok,
        "present": present,
        "k": k,
        "distinct_devices": distinct_devices,
        "reasons": reasons,
    }


def reconstruct(dest: str, shard_dirs: List[str], out_key: str,
                operator: str, reason: str, audit_path: str) -> dict:
    """
    Reconstruct the private key from k valid shards on distinct devices,
    write an audit record, erase the key file, and return the record.
    """
    # Verify root and shards first
    verification = verify(dest, shard_dirs)
    if not verification["ok"]:
        raise ValueError(f"verification failed: {verification['reasons']}")

    root = _load_root(dest)
    k = root["k"]
    commitments = root["commitments"]
    devices_map = root["devices"]

    # Gather valid shards with their index and device
    valid = []  # list of (idx, shard_bytes, device_str)
    for d in shard_dirs:
        try:
            shard_bytes = open(os.path.join(d, "shard.bin"), "rb").read()
            commit_str = open(os.path.join(d, "commitment.txt"), "r", encoding="utf-8").read().strip()
            device_str = open(os.path.join(d, "device.txt"), "r", encoding="utf-8").read().strip()

            if commit_str not in commitments:
                continue
            idx = commitments.index(commit_str)
            if device_str != devices_map[idx]:
                continue
            if not S.verify_shard(shard_bytes, commit_str):
                continue

            valid.append((idx, shard_bytes, device_str))
        except Exception:
            continue

    # Ensure we have at least k distinct devices
    device_to_entry = {}
    for entry in valid:
        if entry[2] not in device_to_entry:
            device_to_entry[entry[2]] = entry
        if len(device_to_entry) >= k:
            break

    if len(device_to_entry) < k:
        raise ValueError("not enough distinct devices for reconstruction")

    selected = list(device_to_entry.values())[:k]
    selected_shards = [e[1] for e in selected]
    shard_indices = [e[0] for e in selected]
    shard_devices = [e[2] for e in selected]

    # Reconstruct key
    start = time.time()
    pem_bytes = S.combine(selected_shards, k)
    duration_ms = int((time.time() - start) * 1000)

    # Write temporary key file
    with open(out_key, "wb") as f:
        f.write(pem_bytes)

    # Verify that the reconstructed public key matches the published one
    try:
        priv = L.load_priv(out_key)
        pub = priv.public_key()
        pub_pem = pub.public_bytes(
            encoding=L.ser.Encoding.PEM,
            format=L.ser.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        if pub_pem.strip() != root["pub_pem"].strip():
            raise ValueError("reconstructed key does not match published public key")
    except Exception as exc:
        # Clean up key file before raising
        if os.path.exists(out_key):
            os.remove(out_key)
        raise ValueError(f"key verification failed: {exc}")

    # Prepare audit record
    # Determine sequence number and previous hash
    seq = 1
    prev_hash = "0" * 64
    if os.path.exists(audit_path):
        with open(audit_path, "r", encoding="utf-8") as f:
            lines = [ln.strip() for ln in f if ln.strip()]
            if lines:
                last = json.loads(lines[-1])
                seq = last.get("seq", 0) + 1
                prev_hash = last.get("hash", "0" * 64)

    key_fingerprint = hashlib.sha256(root["pub_pem"].encode("utf-8")).hexdigest()

    record = {
        "seq": seq,
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "operator": operator,
        "reason": reason,
        "k": k,
        "shards": shard_indices,
        "devices": shard_devices,
        "key_fingerprint": key_fingerprint,
        "duration_ms": duration_ms,
        "erase": True,
        "prev": prev_hash,
    }

    # Compute hash of the record (without the hash field)
    record_bytes = _canonical_bytes(record)
    record_hash = hashlib.sha256(record_bytes).hexdigest()
    record["hash"] = record_hash

    # Append to audit file
    with open(audit_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")

    # Erase the key file
    if os.path.exists(out_key):
        os.remove(out_key)

    return record


def verify_audit(audit_path: str) -> dict:
    """
    Verify the integrity of the audit chain.

    Returns {"ok": bool, "records": int, "reasons": [str]}.
    """
    reasons = []
    ok = True
    records = 0
    prev_hash = "0" * 64

    if not os.path.exists(audit_path):
        return {"ok": True, "records": 0, "reasons": []}

    with open(audit_path, "r", encoding="utf-8") as f:
        for line_no, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception as exc:
                reasons.append(f"line {line_no}: invalid JSON ({exc})")
                ok = False
                continue

            records += 1

            # Extract stored hash and compute expected hash
            stored_hash = rec.get("hash")
            if not stored_hash:
                reasons.append(f"record {rec.get('seq')} missing hash")
                ok = False
                continue

            rec_copy = dict(rec)
            rec_copy.pop("hash", None)
            expected_hash = hashlib.sha256(_canonical_bytes(rec_copy)).hexdigest()
            if stored_hash != expected_hash:
                reasons.append(f"record {rec.get('seq')} hash mismatch")
                ok = False

            # Verify prev linkage
            if rec.get("prev") != prev_hash:
                reasons.append(f"record {rec.get('seq')} prev hash mismatch")
                ok = False

            prev_hash = stored_hash

    return {"ok": ok, "records": records, "reasons": reasons}
