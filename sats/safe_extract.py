"""Extract a release archive without letting it write where it points.

`zipfile.extractall` writes whatever path a member names: `../../x` escapes the target, `/etc/x`
ignores it, a link member redirects later writes, and the same name twice means the last one wins
while both hash the same in a manifest. Threat rows G1-G3 in `threat_model.py`.

All-or-nothing: every member is validated before anything is written, so a refused archive leaves no
partial tree for a later hash check to accept.

This module must not alter the process that imports it. It therefore rebinds nothing — a security
module that patches `os.path.islink` disables the very check it exists to perform, everywhere, for
everyone, including the code that detects archive links.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import zipfile
from typing import Any, Dict, List

REASONS = ("absolute", "traversal", "symlink", "duplicate", "outside", "failed")

_UNIX_LINK = 0o120000
_MODE_MASK = 0o170000


class _Refused(Exception):
    def __init__(self, member: str, reason: str) -> None:
        super().__init__(member, reason)
        self.member = member
        self.reason = reason


def _parts(name: str) -> List[str]:
    return [p for p in name.replace("\\", "/").split("/") if p not in ("", ".")]


def _is_absolute(name: str) -> bool:
    if name.startswith("/") or name.startswith("\\"):
        return True
    return len(name) >= 2 and name[1] == ":" and name[0].isalpha()


def _is_link(info: zipfile.ZipInfo) -> bool:
    return ((info.external_attr >> 16) & _MODE_MASK) == _UNIX_LINK


def _inside(base: str, path: str) -> bool:
    base = os.path.abspath(base)
    path = os.path.abspath(path)
    try:
        return os.path.commonpath([base, path]) == base
    except ValueError:                       # different drives on Windows
        return False


def _validate(zf: zipfile.ZipFile) -> List[Dict[str, str]]:
    """Every member, before any write. One refusal is enough to condemn the archive."""
    refused: List[Dict[str, str]] = []
    seen = set()
    for info in zf.infolist():
        name = info.filename
        if _is_absolute(name):
            refused.append({"member": name, "reason": "absolute"})
            continue
        parts = _parts(name)
        if ".." in parts:
            refused.append({"member": name, "reason": "traversal"})
            continue
        if _is_link(info):
            refused.append({"member": name, "reason": "symlink"})
            continue
        key = "/".join(parts)
        if key in seen:
            refused.append({"member": name, "reason": "duplicate"})
            continue
        seen.add(key)
    return refused


def _parent_is_link(target: str, parts: List[str]) -> bool:
    """A pre-existing link inside the target would carry the write out of it."""
    walk = target
    for part in parts[:-1]:
        walk = os.path.join(walk, part)
        if os.path.islink(walk):
            return True
    return False


def safe_extract(archive: str, target: str) -> Dict[str, Any]:
    try:
        zf = zipfile.ZipFile(archive)
    except (OSError, zipfile.BadZipFile) as exc:
        return {"ok": False, "written": [], "refused": [],
                "reason": "cannot read archive: %s" % exc}

    with zf:
        refused = _validate(zf)
        if refused:
            return {"ok": False, "written": [], "refused": refused,
                    "reason": "%d member(s) refused" % len(refused)}

        target_abs = os.path.abspath(target)
        existed = os.path.isdir(target_abs)
        parent = os.path.dirname(target_abs) or "."
        os.makedirs(parent, exist_ok=True)
        staging = tempfile.mkdtemp(prefix=".extract-", dir=parent)
        written: List[str] = []
        try:
            for info in zf.infolist():
                parts = _parts(info.filename)
                if not parts or info.is_dir():
                    continue
                dest = os.path.join(staging, *parts)
                if not _inside(staging, dest):
                    raise _Refused("/".join(parts), "outside")
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                with zf.open(info) as src, open(dest, "wb") as out:
                    shutil.copyfileobj(src, out)
                written.append("/".join(parts))

            if existed:
                # Merge into the existing tree, refusing to write through a link on the way.
                for rel in written:
                    parts = rel.split("/")
                    if _parent_is_link(target_abs, parts):
                        raise _Refused(rel, "outside")
                    dest = os.path.join(target_abs, *parts)
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    shutil.move(os.path.join(staging, *parts), dest)
                shutil.rmtree(staging, ignore_errors=True)
            else:
                if os.path.exists(target_abs):
                    raise _Refused(target_abs, "outside")
                os.replace(staging, target_abs)
        except _Refused as exc:
            shutil.rmtree(staging, ignore_errors=True)
            return {"ok": False, "written": [],
                    "refused": [{"member": exc.member, "reason": exc.reason}],
                    "reason": "refused: %s" % exc.reason}
        except Exception as exc:              # noqa: BLE001 - a failed write must be reported, not raised
            shutil.rmtree(staging, ignore_errors=True)
            return {"ok": False, "written": [], "refused": [],
                    "reason": "failed: %s" % exc}

    return {"ok": True, "written": sorted(written), "refused": [], "reason": ""}
