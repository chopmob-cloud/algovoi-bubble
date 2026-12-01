import os
import sys
import json
import argparse

import seal_bubble
import bubble_sign


def _process_bubble(bubble_dir: str, operator_pub_path: str) -> dict:
    """Run structural and signature verification on a bubble directory."""
    # Structural verification
    try:
        struct_res = seal_bubble.verify_bubble(bubble_dir)
        struct_ok = bool(struct_res.get("ok"))
        struct_reasons = list(struct_res.get("reasons", []))
        artifacts = int(struct_res.get("artifacts", 0))
    except Exception as exc:  # pragma: no cover
        struct_ok = False
        struct_reasons = [f"structural verification error: {exc}"]
        artifacts = 0

    # Signature verification
    try:
        sign_res = bubble_sign.verify_manifest(bubble_dir, operator_pub_path)
        sign_ok = bool(sign_res.get("ok"))
        sign_reasons = list(sign_res.get("reasons", []))
        signed = bool(sign_res.get("signed"))
    except Exception as exc:  # pragma: no cover
        sign_ok = False
        sign_reasons = [f"signature verification error: {exc}"]
        signed = False

    ok = struct_ok and sign_ok
    reasons = struct_reasons + sign_reasons

    return {
        "path": bubble_dir,
        "ok": ok,
        "reasons": reasons,
        "signed": signed,
        "artifacts": artifacts,
    }


def scan(root: str, operator_pub_path: str) -> dict:
    """
    Recursively walk *root* and verify every bubble (directory containing manifest.json).

    Returns a dict with keys:
        ok (bool), count (int), failed (int), bubbles (list of dicts), reasons (list of str)
    """
    result = {
        "ok": False,
        "count": 0,
        "failed": 0,
        "bubbles": [],
        "reasons": [],
    }

    if not os.path.isdir(root):
        result["reasons"] = [f"root directory not found: {root}"]
        return result

    bubbles = []
    for dirpath, _dirnames, filenames in os.walk(root):
        if "manifest.json" in filenames:
            bubbles.append(_process_bubble(dirpath, operator_pub_path))

    # deterministic ordering
    bubbles.sort(key=lambda b: b["path"])

    count = len(bubbles)
    failed = sum(1 for b in bubbles if not b["ok"])

    result["bubbles"] = bubbles
    result["count"] = count
    result["failed"] = failed

    if count == 0:
        result["ok"] = False
        result["reasons"] = ["no bubbles found under root"]
    else:
        result["ok"] = failed == 0

    return result


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify every bubble under a root directory."
    )
    parser.add_argument("root", help="Root directory containing bubbles")
    parser.add_argument(
        "--pub",
        required=True,
        dest="pub_path",
        help="Path to the operator public key (key.pub.pem)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print full JSON result instead of human‑readable lines",
    )
    args = parser.parse_args(argv)

    res = scan(args.root, args.pub_path)

    if args.json:
        print(json.dumps(res, indent=2))
    else:
        for b in res["bubbles"]:
            line = f"{b['path']}: {'PASS' if b['ok'] else 'FAIL'}"
            if not b["ok"]:
                line += " " + "; ".join(b["reasons"])
            print(line)

    if res["count"] == 0:
        return 2
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
