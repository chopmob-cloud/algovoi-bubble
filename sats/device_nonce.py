import os

import sats_domain as D
import json
import time
import hashlib
import secrets
import tempfile

import sats_seal as L


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def challenge(rootdir: str, shard_dir: str, ttl_s: int = 300) -> dict:
    """
    Issue a fresh challenge for a shard.

    Writes ``shard_dir/challenge.json`` and returns the dict.
    """
    # Compute constellation hash (root.json bytes)
    root_json_path = os.path.join(rootdir, "root.json")
    with open(root_json_path, "rb") as f:
        root_bytes = f.read()
    constellation = _sha256_hex(root_bytes)

    # Compute commitment of the shard
    shard_bin_path = os.path.join(shard_dir, "shard.bin")
    with open(shard_bin_path, "rb") as f:
        shard_bytes = f.read()
    commitment = _sha256_hex(shard_bytes)

    # Fresh nonce
    nonce = secrets.token_bytes(32).hex()

    issued = int(time.time())

    ch = {
        "nonce": nonce,
        "constellation": constellation,
        "commitment": commitment,
        "issued": issued,
        "ttl_s": ttl_s,
    }

    challenge_path = os.path.join(shard_dir, "challenge.json")
    with open(challenge_path, "w", encoding="utf-8") as f:
        json.dump(ch, f, sort_keys=True, separators=(",", ":"))

    return ch


def respond(shard_dir: str, device_priv_path: str, device_name: str) -> dict:
    """
    Sign the challenge for the given device.

    Writes ``shard_dir/device.sig`` (hex) and ``shard_dir/device.txt`` (name).
    Returns ``{"device": device_name, "sig": "<hex>"}``.
    """
    challenge_path = os.path.join(shard_dir, "challenge.json")
    if not os.path.exists(challenge_path):
        raise ValueError("challenge.json not found")

    with open(challenge_path, "r", encoding="utf-8") as f:
        ch = json.load(f)

    payload = {
        "constellation": ch["constellation"],
        "commitment": ch["commitment"],
        "nonce": ch["nonce"],
    }

    payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    priv_key = L.load_priv(device_priv_path)
    sig_bytes = D.sign(priv_key, "nonce", payload_bytes)
    sig_hex = sig_bytes.hex()

    # Write signature
    sig_path = os.path.join(shard_dir, "device.sig")
    with open(sig_path, "w", encoding="utf-8") as f:
        f.write(sig_hex)

    # Write device name (claim)
    dev_txt_path = os.path.join(shard_dir, "device.txt")
    with open(dev_txt_path, "w", encoding="utf-8") as f:
        f.write(device_name + "\n")

    return {"device": device_name, "sig": sig_hex}


def verify_proof(rootdir: str, shard_dir: str, now: float | None = None) -> dict:
    """
    Verify a device proof for a shard.

    Returns ``{"ok": bool, "device": str | None, "reasons": [str]}``.
    """
    reasons = []
    ok = True
    device_name = None

    def fail(msg: str):
        nonlocal ok
        ok = False
        reasons.append(msg)

    # Load root.json (fatal if missing)
    try:
        root_path = os.path.join(rootdir, "root.json")
        with open(root_path, "rb") as f:
            root_bytes = f.read()
        root = json.loads(root_bytes.decode("utf-8"))
        root_hash = _sha256_hex(root_bytes)
    except Exception as exc:
        fail(f"cannot load root.json: {exc}")
        return {"ok": False, "device": None, "reasons": reasons}

    # 1. Load device.txt (identity step)
    device_txt_path = os.path.join(shard_dir, "device.txt")
    try:
        with open(device_txt_path, "r", encoding="utf-8") as f:
            dev_name = f.read().strip()
        device_name = dev_name
    except Exception as exc:
        fail(f"cannot read device.txt: {exc}")
        return {"ok": False, "device": None, "reasons": reasons}

    # 2. Verify device enrollment
    if dev_name not in root.get("device_keys", {}):
        fail(f"device '{dev_name}' not enrolled in root")
        return {"ok": False, "device": None, "reasons": reasons}

    # 3. Check for signature file (identity step)
    sig_path = os.path.join(shard_dir, "device.sig")
    try:
        with open(sig_path, "r", encoding="utf-8") as f:
            sig_hex = f.read().strip()
        sig_bytes = bytes.fromhex(sig_hex)
    except FileNotFoundError:
        fail(f"signature missing for device '{dev_name}'")
        return {"ok": False, "device": None, "reasons": reasons}
    except Exception as exc:
        fail(f"cannot read device.sig: {exc}")
        return {"ok": False, "device": None, "reasons": reasons}

    # 4. Load challenge.json (required for payload)
    challenge_path = os.path.join(shard_dir, "challenge.json")
    try:
        with open(challenge_path, "r", encoding="utf-8") as f:
            ch = json.load(f)
    except Exception as exc:
        fail(f"cannot load challenge.json: {exc}")
        return {"ok": False, "device": None, "reasons": reasons}

    # 5. Constellation binding
    if ch.get("constellation") != root_hash:
        fail("challenge constellation does not match current root")

    # 6. Commitment binding
    shard_bin_path = os.path.join(shard_dir, "shard.bin")
    try:
        with open(shard_bin_path, "rb") as f:
            shard_bytes = f.read()
        actual_commit = _sha256_hex(shard_bytes)
    except Exception as exc:
        fail(f"cannot read shard.bin: {exc}")
        actual_commit = None

    if actual_commit != ch.get("commitment"):
        fail("challenge commitment does not match shard.bin")

    # Optional sanity check with commitment.txt
    commit_txt_path = os.path.join(shard_dir, "commitment.txt")
    try:
        with open(commit_txt_path, "r", encoding="utf-8") as f:
            commit_txt = f.read().strip()
        if commit_txt != actual_commit:
            fail("commitment.txt does not match shard.bin")
    except Exception as exc:
        fail(f"cannot read commitment.txt: {exc}")

    # 7. Verify signature
    payload = {
        "constellation": ch.get("constellation"),
        "commitment": ch.get("commitment"),
        "nonce": ch.get("nonce"),
    }
    payload_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pem_str = root["device_keys"][dev_name]
    try:
        with tempfile.NamedTemporaryFile("w", delete=False) as tf:
            tf.write(pem_str)
            tf_path = tf.name
        pub_key = L.load_pub(tf_path)
    except Exception as exc:
        fail(f"cannot load public key for device '{dev_name}': {exc}")
        pub_key = None
    finally:
        try:
            os.unlink(tf_path)
        except Exception:
            pass

    if pub_key is not None:
        try:
            if not D.verify(pub_key, "nonce", payload_bytes, sig_bytes):
                raise ValueError("nonce signature is not in the nonce domain")
        except Exception as exc:
            fail(f"signature verification failed for device '{dev_name}': {exc}")

    # 8. Time validation
    try:
        issued = int(ch.get("issued", 0))
        ttl = int(ch.get("ttl_s", 0))
        cur = now if now is not None else time.time()
        if issued > cur + 5:
            fail("challenge issued timestamp is in the future")
        elif cur - issued > ttl:
            fail("challenge has expired")
    except Exception as exc:
        fail(f"time validation error: {exc}")

    return {"ok": ok, "device": device_name if ok else None, "reasons": reasons}
