"""Derive a bundle manifest from the tree, and diff a stored one against it."""

from __future__ import annotations

import hashlib
import json
import os


def _sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build(root: str, exclude=()) -> dict:
    exclude = set(exclude or ())
    files = []
    for dirpath, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in exclude)
        for name in sorted(names):
            if name in exclude:
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace("\\", "/")
            files.append({"path": rel, "bytes": os.path.getsize(full), "sha256": _sha(full)})
    files.sort(key=lambda f: f["path"])
    root_hash = hashlib.sha256(
        "".join("%s:%s\n" % (f["path"], f["sha256"]) for f in files).encode("utf-8")).hexdigest()
    return {"files": files, "file_count": len(files),
            "total_bytes": sum(f["bytes"] for f in files), "root_hash": root_hash}


def write_manifest(root: str, out_path: str, exclude=()) -> str:
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(build(root, exclude), fh, indent=2, sort_keys=True)
    return out_path


def diff(manifest: dict, root: str, exclude=()) -> dict:
    now = {f["path"]: f for f in build(root, exclude)["files"]}
    then = {f["path"]: f for f in manifest.get("files", [])}
    return {
        "added": sorted(set(now) - set(then)),
        "removed": sorted(set(then) - set(now)),
        "changed": sorted(p for p in set(now) & set(then)
                          if now[p]["sha256"] != then[p]["sha256"] or now[p]["bytes"] != then[p]["bytes"]),
    }
