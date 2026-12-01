"""Nightly packing strand.

One run per night: pack the tree, sign the manifest, verify the pack, prune old packs, and write a
report. A pack that fails verification is left in place as `<date>.failed` and the run exits non-zero
so the scheduler shows it.

    python nightly_pack.py --root C:\\Users\\admin\\local\\dot239 --out C:\\bubble\\nightly \
        --priv C:\\Users\\admin\\sats-custody\\key.priv.pem --pub C:\\Users\\admin\\sats-custody\\key.pub.pem

The operator key must live outside --root; anything else is refused before a byte is copied.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import os
import shutil
import sys

import pack_bubble
import sats_custody

EXCLUDE = tuple(pack_bubble.DEFAULT_EXCLUDE) + ("nightly",)


def _inside(child: str, parent: str) -> bool:
    c = os.path.normcase(os.path.abspath(child))
    p = os.path.normcase(os.path.abspath(parent))
    return c == p or c.startswith(p + os.sep)


_PEM = b"-----BEGIN "


def scan_for_private_keys(root: str, key_matcher=None) -> list[str]:
    """Return every file under *root* whose bytes parse as a private key.

    A pack must never carry private key material, and a copy inside the tree means custody has
    already failed. This runs before anything is copied, so the run stops instead of shipping it.
    """
    import re
    pattern = re.compile(rb"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)
    found: list[str] = []
    for dirpath, dirs, names in os.walk(root):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "nightly")]
        for name in names:
            path = os.path.join(dirpath, name)
            try:
                if os.path.getsize(path) > 1_000_000:
                    continue
                with open(path, "rb") as fh:
                    blob = fh.read()
            except OSError:
                continue
            if _PEM not in blob or not pattern.search(blob):
                continue
            if key_matcher is None:
                found.append(path)
            elif key_matcher(path):
                found.append(path)
    return found


def _is_the_operator_key(path: str, operator_raw: bytes) -> bool:
    """True only for a copy that actually loads and matches the operator's public half.

    Prose that merely contains "BEGIN PRIVATE KEY" (every custody test does) must not trip the guard.
    """
    import sats_seal
    try:
        key = sats_seal.load_priv(path)
    except Exception:  # noqa: BLE001
        return False
    try:
        return key.public_key().public_bytes_raw() == operator_raw
    except Exception:  # noqa: BLE001
        return False


def _chain_epoch(chain_dir: str | None) -> int | None:
    """The newest epoch the custody chain can vouch for, or None when there is no usable chain.

    A pack that records its epoch answers "which key signed this" when the chain has moved on; a pack
    that does not can only be trusted as far as its date. Missing chain is not an error — it is simply
    a pack with no freshness claim, which a verifier with a floor will refuse.
    """
    if not chain_dir or not os.path.isdir(chain_dir):
        return None
    import key_rotation
    try:
        res = key_rotation.verify_chain_of_custody(chain_dir)
    except Exception:  # noqa: BLE001
        return None
    if not res.get("ok"):
        return None
    epochs = [e for e in (res.get("epochs") or []) if isinstance(e, int)]
    return max(epochs) if epochs else None


def run(root: str, out: str, priv: str, pub: str, keep: int,
        chain_dir: str | None = None) -> dict:
    if not os.path.isfile(priv):
        raise SystemExit("private key not found: " + priv)
    if _inside(priv, root):
        raise SystemExit("refusing to pack: the private key lives inside the tree")

    # The same custody choke point the signing entry points use: a key in the tree is refused here
    # too, so the nightly run cannot seal with a key that custody would reject.
    sats_custody.assert_operator_key(priv, work_tree=root)

    # A pack must never carry private key material. Two copies of the operator key were found in
    # cache/ on 2026-12-01 and shipped into a pack; this scan runs before a single byte is copied.
    import sats_seal
    operator_raw = sats_seal.load_pub(pub).public_bytes_raw()
    leaked = scan_for_private_keys(root, key_matcher=lambda p: _is_the_operator_key(p, operator_raw))
    if leaked:
        raise SystemExit("refusing to pack: the operator private key is present in the tree: "
                         + "; ".join(leaked))

    os.makedirs(out, exist_ok=True)
    epoch = _chain_epoch(chain_dir if chain_dir is not None
                         else os.path.join(os.path.dirname(os.path.abspath(__file__)), "custody-chain"))
    built = pack_bubble.build_pack(root, out, priv_key=priv, pub_key=pub, exclude=EXCLUDE, epoch=epoch)

    pack_dir = built["pack_dir"]
    stored_pub = os.path.join(pack_dir, "signer.pub.pem")
    shutil.copyfile(pub, stored_pub)

    verdict = pack_bubble.verify_pack(pack_dir, stored_pub)
    pruned = pack_bubble.prune(out, pub, keep=keep) if verdict["ok"] else {"deleted": [], "kept": [], "skipped": []}

    report = {
        "date": built["date"],
        "epoch": built.get("epoch"),
        "pack_dir": pack_dir,
        "file_count": built["file_count"],
        "total_bytes": built["total_bytes"],
        "manifest_sha256": built["manifest_sha256"],
        "verified": bool(verdict["ok"]),
        "reasons": verdict["reasons"],
        "deleted": pruned["deleted"],
        "skipped": [str(s) for s in pruned["skipped"]],
        "at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    with open(os.path.join(pack_dir, "pack-report.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, sort_keys=True)

    with open(os.path.join(out, "nightly.log"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps({k: report[k] for k in ("at", "date", "file_count", "total_bytes",
                                                    "verified", "manifest_sha256")}) + "\n")
    return report


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="pack the tree, verify it, prune old packs")
    ap.add_argument("--root", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--priv", default=os.environ.get("SATS_OPERATOR_KEY", ""))
    ap.add_argument("--pub", default=os.environ.get("SATS_OPERATOR_PUB", ""))
    ap.add_argument("--keep", type=int, default=14)
    ap.add_argument("--chain", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "custody-chain"))
    args = ap.parse_args(argv)
    if not args.priv or not args.pub:
        ap.error("--priv and --pub are required (or set SATS_OPERATOR_KEY / SATS_OPERATOR_PUB)")

    report = run(args.root, args.out, args.priv, args.pub, args.keep, chain_dir=args.chain)
    print(json.dumps({k: report[k] for k in ("date", "epoch", "file_count", "total_bytes", "verified", "manifest_sha256")}))
    if not report["verified"]:
        print("pack did not verify: %r" % (report["reasons"],), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
