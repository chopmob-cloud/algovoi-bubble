DEFAULT_EXCLUDE = ("work", "results", "__pycache__", ".git", ".tmp.driveupload")

class PackError(ValueError):
    """Raised for errors during pack creation."""
    pass


import os
import json
import hashlib
import datetime
import shutil
import re

import bubble_sign
import sats_canon


def _utc_today():
    return datetime.datetime.utcnow().strftime("%Y-%m-%d")


def _hash_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _collect_files(root):
    """Return list of (rel_path, size, sha256) for all regular files under root."""
    files = []
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            fpath = os.path.join(dirpath, name)
            if os.path.islink(fpath):
                continue
            rel = os.path.relpath(fpath, root).replace(os.sep, "/")
            size = os.path.getsize(fpath)
            sha = _hash_file(fpath)
            files.append((rel, size, sha))
    files.sort(key=lambda x: x[0])
    return files


def build_pack(src_root: str, out_dir: str, *, priv_key: str, pub_key: str,
               date: str | None = None, epoch: int | None = None,
               exclude: tuple[str, ...] = DEFAULT_EXCLUDE) -> dict:
    """Create a dated pack of src_root under out_dir."""
    if date is None:
        date = _utc_today()
    pack_dir = os.path.join(out_dir, date)

    if os.path.exists(pack_dir):
        raise PackError(f"Pack directory already exists: {pack_dir}")

    # Create pack directory and tree subdirectory
    tree_dir = os.path.join(pack_dir, "tree")
    os.makedirs(tree_dir, exist_ok=True)

    # Copy source tree, respecting top‑level excludes
    for root, dirs, files in os.walk(src_root, topdown=True, followlinks=False):
        rel_root = os.path.relpath(root, src_root)
        if rel_root == ".":
            # filter top‑level directories
            dirs[:] = [d for d in dirs if d not in exclude]
        # Destination directory
        dest_dir = os.path.join(tree_dir, rel_root) if rel_root != "." else tree_dir
        os.makedirs(dest_dir, exist_ok=True)
        for name in files:
            src_path = os.path.join(root, name)
            if os.path.islink(src_path):
                continue
            dest_path = os.path.join(dest_dir, name)
            shutil.copy2(src_path, dest_path)

    # Build manifest
    collected = _collect_files(tree_dir)
    if epoch is not None and (not isinstance(epoch, int) or isinstance(epoch, bool) or epoch < 1):
        raise PackError("epoch must be a positive integer")

    manifest = {
        "version": 1,
        "date": date,
        "file_count": len(collected),
        "total_bytes": sum(sz for _, sz, _ in collected),
        **({"epoch": epoch} if epoch is not None else {}),
        "files": [
            {"path": p, "size": sz, "sha256": sh}
            for p, sz, sh in collected
        ],
    }

    manifest_path = os.path.join(pack_dir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as fh:
        fh.write(sats_canon.dumps(manifest))

    # Compute manifest hash
    with open(manifest_path, "rb") as fh:
        manifest_bytes = fh.read()
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

    # Sign manifest
    sign_res = bubble_sign.sign_manifest(pack_dir, priv_key)
    if not sign_res.get("ok"):
        # cleanup rename on failure
        failed_dir = pack_dir + ".failed"
        os.rename(pack_dir, failed_dir)
        raise PackError("Failed to sign manifest")

    # Verify immediately
    verify_res = bubble_sign.verify_manifest(pack_dir, pub_key)
    if not verify_res.get("ok"):
        failed_dir = pack_dir + ".failed"
        os.rename(pack_dir, failed_dir)
        raise PackError("Signature verification failed after signing")

    return {
        "ok": True,
        "pack_dir": pack_dir,
        "date": date,
        "epoch": manifest.get("epoch"),
        "file_count": manifest["file_count"],
        "total_bytes": manifest["total_bytes"],
        "manifest_sha256": manifest_sha256,
    }


def verify_pack(pack_dir: str, pub_key: str, *, min_epoch: int | None = None) -> dict:
    """Re‑compute hashes and compare against manifest, then verify signature."""
    reasons = []
    if min_epoch is not None and (not isinstance(min_epoch, int) or isinstance(min_epoch, bool)
                                  or min_epoch < 1):
        return {"ok": False, "reasons": ["min_epoch must be a positive integer"],
                "file_count": 0, "total_bytes": 0}
    manifest_path = os.path.join(pack_dir, "manifest.json")
    tree_dir = os.path.join(pack_dir, "tree")

    if not os.path.isfile(manifest_path):
        return {
            "ok": False,
            "reasons": ["missing manifest.json"],
            "file_count": 0,
            "total_bytes": 0,
        }

    try:
        with open(manifest_path, "r", encoding="utf-8") as fh:
            manifest = json.load(fh)
    except Exception as e:
        return {
            "ok": False,
            "reasons": [f"cannot read manifest.json: {e}"],
            "file_count": 0,
            "total_bytes": 0,
        }

    if min_epoch is not None:
        pack_epoch = manifest.get("epoch")
        if not isinstance(pack_epoch, int) or isinstance(pack_epoch, bool):
            reasons.append("pack manifest carries no epoch, so freshness cannot be asserted")
        elif pack_epoch < min_epoch:
            reasons.append("epoch %d is below the required floor %d" % (pack_epoch, min_epoch))

    # Build lookup from manifest
    manifest_files = {f["path"]: f for f in manifest.get("files", [])}
    manifest_paths = set(manifest_files.keys())

    # Walk actual tree
    actual_paths = set()
    for dirpath, _dirs, names in os.walk(tree_dir):
        for name in names:
            fpath = os.path.join(dirpath, name)
            if os.path.islink(fpath):
                continue
            rel = os.path.relpath(fpath, tree_dir).replace(os.sep, "/")
            actual_paths.add(rel)

    # Missing files
    for p in manifest_paths - actual_paths:
        reasons.append(f"missing file: {p}")

    # Extra files
    for p in actual_paths - manifest_paths:
        reasons.append(f"extra file: {p}")

    # Size / hash mismatches
    for p in manifest_paths & actual_paths:
        info = manifest_files[p]
        full_path = os.path.join(tree_dir, p.replace("/", os.sep))
        try:
            size = os.path.getsize(full_path)
        except OSError:
            reasons.append(f"cannot access file: {p}")
            continue
        if size != info["size"]:
            reasons.append(f"size mismatch: {p}")
        sha = _hash_file(full_path)
        if sha != info["sha256"]:
            reasons.append(f"hash mismatch: {p}")

    # Verify signature
    sig_res = bubble_sign.verify_manifest(pack_dir, pub_key)
    if not sig_res.get("ok"):
        # include its reasons
        reasons.extend(sig_res.get("reasons", []))

    ok = len(reasons) == 0 and sig_res.get("ok", False)

    return {
        "ok": ok,
        "reasons": reasons,
        "file_count": manifest.get("file_count", 0),
        "total_bytes": manifest.get("total_bytes", 0),
    }


def prune(out_root: str, pub_key: str, keep: int = 14) -> dict:
    """Delete old verified packs, keep newest `keep` and any unverified packs."""
    date_dir_pattern = re.compile(r"^\d{4}-\d{2}-\d{2}$")
    entries = [
        name for name in os.listdir(out_root)
        if date_dir_pattern.match(name) and os.path.isdir(os.path.join(out_root, name))
    ]
    # Sort newest first (lexicographic works for ISO dates)
    entries.sort(reverse=True)

    kept = []
    deleted = []
    skipped = []

    # Determine which to keep based on `keep`
    to_keep = set(entries[:keep])

    for name in entries:
        pack_path = os.path.join(out_root, name)
        if name in to_keep:
            kept.append(pack_path)
            continue

        # Verify before deletion
        res = verify_pack(pack_path, pub_key)
        if res["ok"]:
            try:
                shutil.rmtree(pack_path)
                deleted.append(pack_path)
            except Exception as e:
                skipped.append((pack_path, f"deletion error: {e}"))
        else:
            kept.append(pack_path)
            reason = "; ".join(res["reasons"]) if res["reasons"] else "verification failed"
            skipped.append((pack_path, reason))

    return {
        "deleted": deleted,
        "kept": kept,
        "skipped": skipped,
    }
