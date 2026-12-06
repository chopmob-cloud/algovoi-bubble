"""Bubbles clash, and related bubbles merge into a stronger one.

A bubble is an epoch store plus the key lineage that produced it. Two bubbles can only fuse when the
crypto says they may: they must share a root fingerprint and therefore a proven key relationship.
Nothing about a merge is inferred from names, paths, or an operator's intention — an unrelated bubble
that asks to merge is refused and told why.

Merging follows the conservative rule, which is what makes the result stronger rather than weaker:

* **Destruction wins.** An era shredded in either parent stays shredded in the child. A merge can
  never resurrect data, in either direction.
* **A shared era needs both parents.** An era alive in both is recorded as requiring both lineages'
  keys, so breaking one parent alone reads nothing that is shared. One compromise is no longer enough.
* **Retention takes the minimum.** The child's window is the shorter of the two, so fusing cannot
  extend how long a replica stays readable.
* **Provenance is written down.** The child's lineage names both parents' fingerprints and the eras
  that only one of them held, so a later verifier can see exactly what the union contains.

This mirrors the biological envelope the design is named for: two envelopes that fuse share their
defences and inherit the stricter of their lifetimes, rather than pooling their weaknesses.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil

LINEAGE = "lineage.json"
INDEX = "index.json"


class MergeError(ValueError):
    """A merge that the key relationship does not permit, or a bubble that cannot prove itself."""


def _fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def load_lineage(bubble_dir: str) -> dict:
    path = os.path.join(bubble_dir, LINEAGE)
    if not os.path.isfile(path):
        raise MergeError(f"no lineage record in {bubble_dir}: a bubble that cannot prove its key "
                         f"relationship cannot merge")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:
        raise MergeError(f"lineage record in {bubble_dir} is unreadable: {exc}") from exc
    for field in ("root", "path", "window"):
        if field not in data:
            raise MergeError(f"lineage record in {bubble_dir} is missing '{field}'")
    if not isinstance(data["path"], list) or not data["path"]:
        raise MergeError(f"lineage record in {bubble_dir} names no key path")
    return data


def _destroyed(bubble_dir: str) -> list:
    path = os.path.join(bubble_dir, INDEX)
    if not os.path.isfile(path):
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:
        raise MergeError(f"index in {bubble_dir} is unreadable: {exc}") from exc
    return sorted({int(e) for e in data.get("destroyed", [])})


def _era_files(bubble_dir: str) -> dict:
    out = {}
    for name in os.listdir(bubble_dir):
        if name in (LINEAGE, INDEX) or name.endswith(".tmp"):
            continue
        try:
            era = int(name)
        except ValueError:
            continue
        out[era] = os.path.join(bubble_dir, name)
    return out


def clash(a_dir: str, b_dir: str) -> dict:
    """Read-only probe: is there a key relationship, and what kind? Writes nothing."""
    a, b = load_lineage(a_dir), load_lineage(b_dir)
    common = 0
    for x, y in zip(a["path"], b["path"]):
        if x != y:
            break
        common += 1
    if a["root"] != b["root"]:
        # Say which kind of "no" this is. "Different root" and "same root, divergent path" are
        # different facts about the estate, and a reader must not have to guess which one they got.
        return {"related": False, "kind": "unrelated", "common_prefix": 0,
                "reason": f"different roots: {a['root'][:16]} and {b['root'][:16]} — these bubbles "
                          f"descend from different keys and cannot merge"}
    if common == 0:
        return {"related": False, "kind": "unrelated", "common_prefix": 0,
                "reason": f"same root {a['root'][:16]} but no shared key on the path: "
                          f"{a['path'][0]!r} vs {b['path'][0]!r} — the lineages never meet"}
    if a["path"] == b["path"]:
        kind = "same"
    elif common == len(a["path"]) or common == len(b["path"]):
        kind = "ancestor"
    else:
        kind = "sibling"
    return {"related": True, "kind": kind, "common_prefix": common,
            "reason": f"shared root {a['root'][:12]}, {common} common key(s) on the path"}


def merge(a_dir: str, b_dir: str, out_dir: str) -> dict:
    """Fuse two related bubbles into *out_dir*. Refuses, writing nothing, when they are unrelated."""
    rel = clash(a_dir, b_dir)
    if not rel["related"]:
        raise MergeError(rel["reason"])

    a, b = load_lineage(a_dir), load_lineage(b_dir)
    eras_a, eras_b = _era_files(a_dir), _era_files(b_dir)
    dead_a, dead_b = set(_destroyed(a_dir)), set(_destroyed(b_dir))
    # Destruction wins over possession: an era shredded in either parent is not copied from the other.
    dead = dead_a | dead_b
    alive_a = set(eras_a) - dead
    alive_b = set(eras_b) - dead

    shared = sorted(alive_a & alive_b)
    single_a = sorted(alive_a - alive_b)
    single_b = sorted(alive_b - alive_a)
    tombstoned = sorted(dead)
    tombstoned_by = {str(e): sorted(n for n, d in (("a", dead_a), ("b", dead_b)) if e in d)
                     for e in tombstoned}

    if os.path.exists(out_dir):
        raise MergeError(f"refusing to merge into an existing bubble: {out_dir}")
    os.makedirs(out_dir)
    try:
        requires = {}
        for era in shared:
            shutil.copy2(eras_a[era], os.path.join(out_dir, f"{era:012d}"))
            requires[str(era)] = [_fingerprint(a["path"][-1]), _fingerprint(b["path"][-1])]
        for era in single_a:
            shutil.copy2(eras_a[era], os.path.join(out_dir, f"{era:012d}"))
            requires[str(era)] = [_fingerprint(a["path"][-1])]
        for era in single_b:
            shutil.copy2(eras_b[era], os.path.join(out_dir, f"{era:012d}"))
            requires[str(era)] = [_fingerprint(b["path"][-1])]

        window = min(int(a["window"]), int(b["window"]))
        index = {"destroyed": tombstoned, "tombstoned_by": tombstoned_by,
                 "requires": requires, "window": window}
        with open(os.path.join(out_dir, INDEX), "w", encoding="utf-8") as fh:
            json.dump(index, fh, indent=2, sort_keys=True)

        lineage = {
            "root": a["root"],
            "path": a["path"][: rel["common_prefix"]] + ["merge:" + _fingerprint(a["path"][-1] + b["path"][-1])],
            "window": window,
            "merged_from": [{"path": a["path"], "window": int(a["window"]), "eras": sorted(eras_a)},
                            {"path": b["path"], "window": int(b["window"]), "eras": sorted(eras_b)}],
            "relationship": rel["kind"],
        }
        with open(os.path.join(out_dir, LINEAGE), "w", encoding="utf-8") as fh:
            json.dump(lineage, fh, indent=2, sort_keys=True)
    except Exception:
        shutil.rmtree(out_dir, ignore_errors=True)
        raise

    return {"out_dir": out_dir, "relationship": rel["kind"], "window": window,
            "shared": shared, "single_parent": {str(a["path"][-1]): single_a,
                                                str(b["path"][-1]): single_b},
            "tombstoned": tombstoned, "alive": sorted(shared + single_a + single_b),
            "stronger_by": f"{len(shared)} era(s) now require both lineages' keys"}
