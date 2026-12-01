"""Render and check the bundle's `MANIFEST.md` from the tree it describes.

The manifest is the bundle's own table of contents: every shipped path with its byte size,
so a reader can see that what arrived is what was meant to arrive. It is only worth anything
if it is derived rather than maintained, because a hand-written table drifts the moment
somebody adds a file, and a manifest that omits a file is worse than no manifest: it invites
the reader to trust a list that is not the list.

The set of described directories is explicit rather than "everything", so the manifest does
not start describing the repository's own scaffolding (`.git`, `.proof`, this file's
neighbours at the root) the first time somebody runs it.
"""

from __future__ import annotations

import os
from typing import Dict, List, Tuple

DESCRIBED_DIRS = ("docs", "jobs", "sats", "work")
_SKIP_DIRS = ("__pycache__", ".git", ".proof")
_SKIP_SUFFIXES = (".pyc",)


def entries(root: str) -> List[Tuple[str, int]]:
    """Return (relative path, byte size) for every file the bundle ships, sorted by path."""
    out: List[Tuple[str, int]] = []
    for top in DESCRIBED_DIRS:
        base = os.path.join(root, top)
        if not os.path.isdir(base):
            continue
        for dirpath, dirs, names in os.walk(base):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS)
            for name in sorted(names):
                if name.endswith(_SKIP_SUFFIXES):
                    continue
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, root).replace(os.sep, "/")
                out.append((rel, os.path.getsize(path)))
    out.sort(key=lambda item: item[0])
    return out


def render(rows: List[Tuple[str, int]], date: str) -> str:
    """Render the manifest text for *rows*, dated *date* (YYYY-MM-DD)."""
    lines = [
        f"# Manifest — bubble estate code, gates and docs, {date}",
        "",
        "| bytes | path |",
        "|---|---|",
    ]
    total = 0
    for rel, size in rows:
        total += size
        lines.append(f"| {size:,} | `{rel}` |")
    lines.append("")
    lines.append(f"total: {len(rows)} files, {total:,} bytes")
    lines.append("")
    return "\n".join(lines)


def date_of(manifest_text: str) -> str:
    """Read the date out of an existing manifest title, falling back to 2026-12-01."""
    for line in manifest_text.splitlines():
        if line.startswith("# Manifest"):
            tail = line.rsplit(",", 1)[-1].strip()
            if len(tail) == 10 and tail[4] == "-" and tail[7] == "-":
                return tail
    return "2026-12-01"


def diff(root: str, manifest_path: str) -> Dict[str, list]:
    """
    Compare the tree against the manifest.

    Returns {"missing": [...], "extra": [...], "size_changed": [...]} where
    missing = on disk but not listed, extra = listed but not on disk.
    """
    with open(manifest_path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    listed: Dict[str, int] = {}
    for line in text.splitlines():
        parts = [p.strip() for p in line.strip().strip("|").split("|")]
        if len(parts) != 2 or not parts[1].startswith("`"):
            continue
        try:
            size = int(parts[0].replace(",", ""))
        except ValueError:
            continue
        listed[parts[1].strip("`")] = size

    on_disk = {rel: size for rel, size in entries(root)}
    return {
        "missing": sorted(set(on_disk) - set(listed)),
        "extra": sorted(set(listed) - set(on_disk)),
        "size_changed": sorted(
            rel for rel in set(on_disk) & set(listed) if on_disk[rel] != listed[rel]
        ),
    }
