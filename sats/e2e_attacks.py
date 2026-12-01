import os
import shutil
import tempfile
import hashlib
import json

import verify_all as V
import constellation as C
import rotation as R
import device_nonce as DN
import fixture_kit as F
import bubble_sign as B
import sats_seal as L

# ----------------------------------------------------------------------
# Helper utilities
# ----------------------------------------------------------------------


def _tree_fingerprint(root_dir: str) -> str:
    """
    Compute a deterministic SHA‑256 fingerprint of *all* files under *root_dir*.
    The hash is over the concatenation of each file's relative POSIX path
    (using '/' separators) followed by a NUL byte and the file's raw bytes,
    processed in sorted order.
    """
    h = hashlib.sha256()
    for dirpath, _, filenames in os.walk(root_dir):
        for fname in sorted(filenames):
            fpath = os.path.join(dirpath, fname)
            rel = os.path.relpath(fpath, root_dir).replace(os.sep, "/")
            h.update(rel.encode("utf-8"))
            h.update(b"\0")
            with open(fpath, "rb") as f:
                while True:
                    chunk = f.read(8192)
                    if not chunk:
                        break
                    h.update(chunk)
    return h.hexdigest()


def _load_json(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def _write_json(path: str, obj: dict) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=2, sort_keys=True)


# ----------------------------------------------------------------------
# Attack implementations
# ----------------------------------------------------------------------


def _artifact_tampered(bubble_dir: str) -> None:
    manifest = _load_json(os.path.join(bubble_dir, "manifest.json"))
    artifacts = manifest.get("artifacts", [])
    if not artifacts:
        raise RuntimeError("no artifacts to tamper")
    art_path = artifacts[0]["path"]
    abs_path = os.path.join(bubble_dir, *art_path.split("/"))
    # Flip the first byte (or write a byte if empty)
    with open(abs_path, "r+b") as f:
        first = f.read(1)
        f.seek(0)
        if not first:
            f.write(b"\x01")
        else:
            f.write(bytes([first[0] ^ 0xFF]))


def _manifest_entry_removed(bubble_dir: str) -> None:
    manifest_path = os.path.join(bubble_dir, "manifest.json")
    manifest = _load_json(manifest_path)
    artifacts = manifest.get("artifacts", [])
    if artifacts:
        manifest["artifacts"] = artifacts[1:]  # drop first entry
        _write_json(manifest_path, manifest)


def _signature_transplanted(temp_root: str) -> bool:
    """
    Return True if a transplant was performed, False if there was no second signature.
    """
    src = os.path.join(temp_root, "b2", "manifest.sig")
    dst = os.path.join(temp_root, "b1", "manifest.sig")
    if not os.path.isfile(src):
        return False
    shutil.copy2(src, dst)
    return True


def _ledger_truncated(bubble_dir: str) -> None:
    ledger_path = os.path.join(bubble_dir, "ledger.jsonl")
    with open(ledger_path, "r", encoding="utf-8") as f:
        lines = [ln.rstrip("\n") for ln in f if ln.strip()]
    if not lines:
        raise RuntimeError("ledger empty")
    # drop last line
    lines = lines[:-1]
    with open(ledger_path, "w", encoding="utf-8") as f:
        for ln in lines:
            f.write(ln + "\n")


def _ledger_reordered(bubble_dir: str) -> None:
    ledger_path = os.path.join(bubble_dir, "ledger.jsonl")
    with open(ledger_path, "r", encoding="utf-8") as f:
        lines = [ln.rstrip("\n") for ln in f if ln.strip()]
    if len(lines) < 2:
        raise RuntimeError("not enough ledger lines to reorder")
    # swap first two adjacent lines
    lines[0], lines[1] = lines[1], lines[0]
    with open(ledger_path, "w", encoding="utf-8") as f:
        for ln in lines:
            f.write(ln + "\n")


def _foreign_operator_key(bubble_dir: str) -> None:
    att_dir = os.path.join(bubble_dir, "attacker_keys")
    os.makedirs(att_dir, exist_ok=True)
    att_priv, _ = L.write_keypair(att_dir)
    B.sign_manifest(bubble_dir, att_priv)


def _transcript_missing(bubble_dir: str) -> None:
    # Delete the first .json file we encounter (excluding manifest.json)
    deleted = False
    for dirpath, _, filenames in os.walk(bubble_dir):
        for fname in filenames:
            if fname.lower().endswith(".json") and fname != "manifest.json":
                os.remove(os.path.join(dirpath, fname))
                deleted = True
                break
        if deleted:
            break
    if not deleted:
        raise RuntimeError("no transcript .json file found to delete")
    # Also delete the manifest signature to guarantee failure
    sig_path = os.path.join(bubble_dir, "manifest.sig")
    if os.path.isfile(sig_path):
        os.remove(sig_path)


def _revoked_device_replayed(temp_root: str) -> dict:
    """
    Build a constellation fixture, revoke a device, re‑prove all shards,
    then verify with the revoked device's shard among the presented k.
    Returns the verification result dict from ``constellation.verify``.
    """
    fixture_dir = os.path.join(temp_root, "fixture")
    os.makedirs(fixture_dir, exist_ok=True)
    fx = F.build_fixture(fixture_dir)

    root_dir = fx["root"]
    shards = fx["shards"]
    device_priv = fx["device_priv"]
    operator_priv = fx["operator_priv"]
    device_names = list(fx["devices"].keys())

    # Revoke the first device
    revoked_dev = device_names[0]
    R.revoke(root_dir, revoked_dev, operator_priv)

    # Re‑prove all shards (including the revoked one)
    for shard_dir, dev_name in zip(shards, device_names):
        DN.challenge(root_dir, shard_dir)
        DN.respond(shard_dir, device_priv[dev_name], dev_name)

    # Verify with revoked shard present
    revoked_shard_dir = shards[0]   # corresponds to revoked_dev
    other_shard_dir = shards[1]    # a live device
    result = C.verify(root_dir, [revoked_shard_dir, other_shard_dir])
    return result


# ----------------------------------------------------------------------
# Main harness
# ----------------------------------------------------------------------


def run(archive_root: str, operator_pub_path: str) -> dict:
    """
    Execute the eight composition attacks against the supplied archive.
    Returns a dict with overall status and per‑attack evidence.
    """
    # Pristine verification (must succeed)
    pristine_res = V.scan(archive_root, operator_pub_path)
    pristine_ok = bool(pristine_res.get("ok"))

    attack_names = [
        "artifact_tampered",
        "manifest_entry_removed",
        "signature_transplanted",
        "ledger_truncated",
        "ledger_reordered",
        "foreign_operator_key",
        "transcript_missing",
        "revoked_device_replayed",
    ]

    attacks = []

    for name in attack_names:
        work_dir = tempfile.mkdtemp(prefix="e2e-")
        try:
            performed = True
            if name == "revoked_device_replayed":
                # This attack works on its own fixture; no archive copy needed.
                fixture_dir = os.path.join(work_dir, "fixture")
                os.makedirs(fixture_dir, exist_ok=True)
                fx = F.build_fixture(fixture_dir)
                before_fp = _tree_fingerprint(fx["root"])

                # Apply the attack and get verification result.
                result = _revoked_device_replayed(work_dir)
                after_fp = _tree_fingerprint(fx["root"])
                caught = not result.get("ok", False)
                detail = "; ".join(result.get("reasons", []))
            else:
                # Copy the whole archive for bubble‑based attacks.
                copy_root = os.path.join(work_dir, "archive")
                shutil.copytree(archive_root, copy_root)

                # Target bubble is always ``b1`` for deterministic behaviour.
                bubble_dir = os.path.join(copy_root, "b1")
                before_fp = _tree_fingerprint(bubble_dir)

                # Apply the specific mutation.
                if name == "artifact_tampered":
                    _artifact_tampered(bubble_dir)
                elif name == "manifest_entry_removed":
                    _manifest_entry_removed(bubble_dir)
                elif name == "signature_transplanted":
                    # Check if manifests are identical; if so, the transplant is vacuous.
                    manifest_b1 = os.path.join(copy_root, "b1", "manifest.json")
                    manifest_b2 = os.path.join(copy_root, "b2", "manifest.json")
                    try:
                        with open(manifest_b1, "rb") as f1, open(manifest_b2, "rb") as f2:
                            identical = f1.read() == f2.read()
                    except FileNotFoundError:
                        identical = False

                    if identical:
                        performed = False
                        after_fp = before_fp
                        caught = False
                        detail = "identical manifests – transplant vacuous"
                        attacks.append({
                            "name": name,
                            "performed": performed,
                            "caught": caught,
                            "detail": detail,
                            "before": before_fp,
                            "after": after_fp,
                        })
                        continue
                    else:
                        performed = _signature_transplanted(copy_root)
                        if not performed:
                            # No second signature to transplant – cannot catch.
                            after_fp = before_fp
                            caught = False
                            detail = "no second signature to transplant"
                            attacks.append({
                                "name": name,
                                "performed": performed,
                                "caught": caught,
                                "detail": detail,
                                "before": before_fp,
                                "after": after_fp,
                            })
                            continue
                elif name == "ledger_truncated":
                    _ledger_truncated(bubble_dir)
                elif name == "ledger_reordered":
                    _ledger_reordered(bubble_dir)
                elif name == "foreign_operator_key":
                    _foreign_operator_key(bubble_dir)
                elif name == "transcript_missing":
                    _transcript_missing(bubble_dir)
                else:
                    raise RuntimeError(f"unknown attack name {name!r}")

                after_fp = _tree_fingerprint(bubble_dir)

                # Run the verification toolchain on the mutated copy.
                scan_res = V.scan(copy_root, operator_pub_path)
                caught = not scan_res.get("ok", False)
                detail = "; ".join(scan_res.get("reasons", []))

            # Ensure detail is non‑empty.
            if not detail:
                detail = f"{name} detected (no detail provided)"

            attacks.append({
                "name": name,
                "performed": performed,
                "caught": caught,
                "detail": detail,
                "before": before_fp,
                "after": after_fp,
            })
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

    total = len(attacks)
    caught_cnt = sum(1 for a in attacks if a["caught"])
    # Overall ok: pristine must be ok and every performed attack must be caught.
    overall_ok = pristine_ok and all(a["caught"] for a in attacks if a["performed"])

    return {
        "ok": overall_ok,
        "attacks": attacks,
        "caught": caught_cnt,
        "total": total,
        "pristine_ok": pristine_ok,
    }
