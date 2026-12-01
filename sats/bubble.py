"""
Bubble merging utilities.

A *bubble* is a self‑contained seal: it owns a private key, a ledger of evidence and a
public key.  A *merged* bubble is a view that references other bubbles (or merged
bubbles) and is only valid while at least ``threshold`` of those children are
accessible.

Honest limits
-------------
- A captured bubble’s key still signs perfectly; signatures cannot tell a thief
  from the owner.
- A merged bubble is a view over living children, not a copy: it is valid only
  where its children are reachable.
- The threshold protects against capture of fewer than *k* devices.  It says
  nothing about a capture of *k*.
- No claim of unbreakability.
"""

from __future__ import annotations

import os
import json
import hashlib
import shutil
from typing import List, Dict, Any, Set

import sats_seal


def _sha256_file(path: str) -> str:
    """Return the hex SHA‑256 digest of the file at *path*."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def _fingerprint_pubkey(pem: bytes) -> str:
    """Fingerprint of a PEM public key – SHA‑256 of the raw PEM bytes."""
    return hashlib.sha256(pem).hexdigest()


def _load_pubkey(pem_path: str) -> bytes:
    with open(pem_path, "rb") as f:
        return f.read()


def _canonical_json(obj: Any) -> bytes:
    """Canonical JSON encoding: sorted keys, no whitespace."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def merge(
    children: List[str],
    priv_path: str,
    out_dir: str,
    threshold: int = 2,
) -> Dict[str, Any]:
    """
    Merge a list of child bubbles/merged bubbles into a new merged bubble.

    Parameters
    ----------
    children : list[str]
        Paths to child directories.  Each directory must contain ``ledger.jsonl`` and
        ``key.pub.pem``.
    priv_path : str
        Path to the private key that will sign the merged manifest.
    out_dir : str
        Directory where the merged bubble will be written.  It will receive
        ``ledger.jsonl`` and ``key.pub.pem``.
    threshold : int, optional
        Minimum number of children that must verify for the merged bubble to be
        considered valid (default 2).

    Returns
    -------
    dict
        Summary of the merge operation.
    """
    if len(children) < threshold:
        raise ValueError(f"need at least {threshold} children, got {len(children)}")

    os.makedirs(out_dir, exist_ok=True)

    child_manifests: List[Dict[str, Any]] = []
    total_leaves = 0
    all_hosts: Set[str] = set()

    for child in children:
        child_dir = os.path.abspath(child)
        ledger_path = os.path.join(child_dir, "ledger.jsonl")
        pub_path = os.path.join(child_dir, "key.pub.pem")

        if not os.path.isfile(ledger_path) or not os.path.isfile(pub_path):
            raise FileNotFoundError(f"child {child_dir} missing ledger or public key")

        # Verify the child – use the appropriate verification routine.
        # If the child is itself a merged bubble we call our verify, otherwise the
        # primitive seal verification.
        try:
            # Peek at the first line to decide.
            with open(ledger_path, "r", encoding="utf-8") as f:
                first_line = f.readline()
                data = json.loads(first_line) if first_line else {}
                is_merged = isinstance(data, dict) and "manifest" in data
        except Exception:
            is_merged = False

        if is_merged:
            verify_res = verify(ledger_path, pub_path)
        else:
            verify_res = sats_seal.verify(ledger_path, sats_seal.load_pub(pub_path),
                                          require_reproductions=True, min_reproductions=2)

        if not verify_res.get("ok"):
            raise RuntimeError(f"child verification failed for {child_dir}: {verify_res}")

        child_sha = _sha256_file(ledger_path)
        child_pub_pem = _load_pubkey(pub_path)
        child_fingerprint = _fingerprint_pubkey(child_pub_pem)

        child_leaves = int(verify_res.get("leaves", 0))
        child_hosts = list(verify_res.get("hosts", []))

        total_leaves += child_leaves
        all_hosts.update(child_hosts)

        kind = "merge" if is_merged else "bubble"

        child_manifests.append(
            {
                "kind": kind,
                "path": ledger_path,
                "ledger_sha256": child_sha,
                "pubkey_fingerprint": child_fingerprint,
                "leaves": child_leaves,
                "hosts": child_hosts,
            }
        )

    merged_manifest = {
        "threshold": threshold,
        "children": child_manifests,
    }

    manifest_bytes = _canonical_json(merged_manifest)
    _priv = sats_seal.load_priv(priv_path)
    signature_hex = _priv.sign(manifest_bytes).hex()

    ledger_path = os.path.join(out_dir, "ledger.jsonl")
    with open(ledger_path, "w", encoding="utf-8") as f:
        json.dump(
            {"manifest": merged_manifest, "signature": signature_hex},
            f,
            separators=(",", ":"),
        )
        f.write("\n")

    pub_src = priv_path.replace(".pem", ".pub.pem")
    if not os.path.isfile(pub_src):
        # sats_seal names its pair key.priv.pem / key.pub.pem, so pair by directory too.
        same_dir_pub = os.path.join(os.path.dirname(os.path.abspath(priv_path)), "key.pub.pem")
        if os.path.isfile(same_dir_pub):
            pub_src = same_dir_pub
        else:
            raise FileNotFoundError(f"public key for {priv_path} not found")
    pub_dst = os.path.join(out_dir, "key.pub.pem")
    shutil.copyfile(pub_src, pub_dst)

    summary = {
        "leaves": total_leaves,
        "hosts": sorted(all_hosts),
        "threshold": threshold,
        "children": len(children),
        "verified": len(children),
        "signature": signature_hex,
    }
    return summary


def _scan_blocks(ledger_path: str) -> Dict[str, Any]:
    """Hosts and PASS reproductions, read straight from the signed blocks.

    ``sats_seal.verify`` reports only ok/risk/reasons, so the merge layer derives its own counts
    rather than trusting a caller-supplied number.
    """
    hosts: Set[str] = set()
    repros = 0
    stage_hosts: Dict[str, str] = {}
    with open(ledger_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                blk = json.loads(line)
            except Exception:
                continue
            h = blk.get("host")
            if h:
                hosts.add(h)
            if blk.get("kind") == "stage":
                stage_hosts[blk.get("stage", "")] = h or ""
            elif blk.get("kind") == "reproduction" and blk.get("verdict") == "PASS":
                if (blk.get("host") or "") != stage_hosts.get(blk.get("stage", ""), ""):
                    repros += 1
    return {"hosts": sorted(hosts), "reproductions": repros}


def _count_reproductions(ledger_path: str) -> int:
    """Leaf reproductions, summed recursively — a merged child must not report zero."""
    with open(ledger_path, "r", encoding="utf-8") as f:
        first = f.readline()
    w = json.loads(first) if first.strip() else {}
    if isinstance(w, dict) and "manifest" in w:
        return sum(_count_reproductions(c.get("path", ""))
                   for c in w["manifest"].get("children", []) if c.get("path"))
    return _scan_blocks(ledger_path)["reproductions"]


def _verify_child(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Exception-safe wrapper: a missing or unreadable child is a failed child, not a crash."""
    try:
        return _verify_child_inner(entry)
    except Exception as exc:
        return {"ok": False, "reasons": [f"child unreadable: {type(exc).__name__}: {exc}"],
                "leaves": 0, "hosts": [], "reproductions": 0}


def _verify_child_inner(entry: Dict[str, Any]) -> Dict[str, Any]:
    """
    Verify a single child entry from a merged manifest.

    Returns a dict with keys:
        ok (bool), reasons (list), leaves (int), hosts (list), reproductions (int)
    """
    ledger_path = entry["path"]
    child_dir = os.path.dirname(ledger_path)
    pub_path = os.path.join(child_dir, "key.pub.pem")

    # Determine whether this child is a merged bubble.
    try:
        with open(ledger_path, "r", encoding="utf-8") as f:
            first_line = f.readline()
            data = json.loads(first_line) if first_line else {}
            is_merged = isinstance(data, dict) and "manifest" in data
    except Exception:
        is_merged = False

    if is_merged:
        # Use our own verification for merged children.
        res = verify(ledger_path, pub_path)
        # Normalise to the expected shape.
        normalized = {
            "ok": res.get("ok", False),
            "reasons": res.get("reasons", []),
            "leaves": int(res.get("leaves", 0)),
            "hosts": list(res.get("hosts", [])),
            "reproductions": _count_reproductions(ledger_path),
        }
    else:
        # Primitive seal verification: verify() wants a loaded key, not a path.
        pub = sats_seal.load_pub(pub_path)
        res = sats_seal.verify(ledger_path, pub, require_reproductions=True,
                               min_reproductions=2)
        scanned = _scan_blocks(ledger_path)
        normalized = {
            "ok": res.get("ok", False),
            "reasons": res.get("reasons", []),
            "leaves": 1,
            "hosts": scanned["hosts"],
            "reproductions": scanned["reproductions"],
        }

    # Verify stored SHA‑256 matches actual file.
    stored_sha = entry.get("ledger_sha256")
    actual_sha = _sha256_file(ledger_path)
    if stored_sha != actual_sha:
        normalized = {
            "ok": False,
            "reasons": [f"ledger SHA‑256 mismatch for {ledger_path}"],
            "leaves": 0,
            "hosts": [],
            "reproductions": 0,
        }

    return normalized


def verify(ledger_path: str, pub_path: str) -> Dict[str, Any]:
    """
    Verify a merged bubble.

    Parameters
    ----------
    ledger_path : str
        Path to ``ledger.jsonl`` of the merged bubble.
    pub_path : str
        Path to the public key that signed the merged manifest.

    Returns
    -------
    dict
        {
            "ok": bool,
            "reasons": [str],
            "leaves": int,
            "children": int,
            "verified": int,
            "threshold": int,
            "hosts": [str],
        }
    """
    reasons: List[str] = []
    total_leaves = 0
    total_hosts: Set[str] = set()
    verified_children = 0

    with open(ledger_path, "r", encoding="utf-8") as f:
        line = f.readline()
        if not line:
            raise ValueError("empty ledger")
        wrapper = json.loads(line)

    manifest = wrapper.get("manifest")
    signature = wrapper.get("signature")

    if manifest is None or signature is None:
        raise ValueError("ledger does not contain a manifest and signature")

    manifest_bytes = _canonical_json(manifest)
    _pub = sats_seal.load_pub(pub_path)
    try:
        # mldsa's verify returns None on success and raises InvalidSignature on failure.
        _pub.verify(bytes.fromhex(signature), manifest_bytes)
        _ok_sig = True
    except Exception:
        _ok_sig = False
    sig_ok = _ok_sig
    if not _ok_sig:
        reasons.append("merged manifest signature invalid")

    threshold = int(manifest.get("threshold", 0))
    children = manifest.get("children", [])

    for child_entry in children:
        child_res = _verify_child(child_entry)
        if child_res.get("ok"):
            verified_children += 1
            total_leaves += int(child_res.get("leaves", 0))
            total_hosts.update(child_res.get("hosts", []))
        else:
            reasons.extend(child_res.get("reasons", []))

    # A failed child below the threshold is a permitted loss (capture), not a broken merge.
    ok = bool(sig_ok) and (verified_children >= threshold)

    return {
        "ok": ok,
        "reasons": reasons,
        "leaves": total_leaves,
        "children": len(children),
        "verified": verified_children,
        "threshold": threshold,
        "hosts": sorted(total_hosts),
    }


def strength(ledger_path: str) -> Dict[str, Any]:
    """
    Compute the strength of a merged bubble.

    Returns a dict with keys:
        score (float), leaves (int), hosts (list), reproductions (int),
        keys (list), threshold (int), verified (int)
    """
    with open(ledger_path, "r", encoding="utf-8") as f:
        wrapper = json.loads(f.readline())
    if not isinstance(wrapper, dict) or "manifest" not in wrapper:
        # A plain bubble: one leaf, counted from its own signed blocks.
        scanned = _scan_blocks(ledger_path)
        pub_path = os.path.join(os.path.dirname(os.path.abspath(ledger_path)), "key.pub.pem")
        fps = []
        try:
            fps = [_fingerprint_pubkey(_load_pubkey(pub_path))]
        except Exception:
            pass
        return {
            "score": float(scanned["reproductions"] * len(scanned["hosts"]) * 1),
            "leaves": 1,
            "hosts": scanned["hosts"],
            "reproductions": scanned["reproductions"],
            "keys": sorted(fps),
            "threshold": 0,
            "verified": 1,
        }
    manifest = wrapper["manifest"]
    threshold = int(manifest.get("threshold", 0))
    children = manifest.get("children", [])

    total_leaves = 0
    total_hosts: Set[str] = set()
    total_reproductions = 0
    leaf_fingerprints: Set[str] = set()

    for child_entry in children:
        child_res = _verify_child(child_entry)
        if child_res.get("ok"):
            leaves = int(child_res.get("leaves", 0))
            total_leaves += leaves
            total_hosts.update(child_res.get("hosts", []))
            total_reproductions += int(child_res.get("reproductions", 0))

            fp = child_entry.get("pubkey_fingerprint")
            if fp:
                leaf_fingerprints.add(fp)

    merger_pub_path = os.path.join(os.path.dirname(ledger_path), "key.pub.pem")
    merger_fp = _fingerprint_pubkey(_load_pubkey(merger_pub_path))
    leaf_fingerprints.add(merger_fp)

    distinct_hosts = len(total_hosts)
    score = float(total_reproductions * distinct_hosts * total_leaves)

    verified_count = sum(1 for c in children if _verify_child(c).get("ok"))

    return {
        "score": score,
        "leaves": total_leaves,
        "hosts": sorted(total_hosts),
        "reproductions": total_reproductions,
        "keys": sorted(leaf_fingerprints),
        "threshold": threshold,
        "verified": verified_count,
    }
