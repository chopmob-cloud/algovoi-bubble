"""Regenerate MANIFEST.md from the tree. Thin wrapper around sats/bundle_manifest.py.

    python work/campaign/make_manifest.py            # rewrite, keeping the shipped date
    python work/campaign/make_manifest.py --date 2026-12-02
"""

import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, os.path.join(ROOT, "sats"))

import bundle_manifest as BM  # noqa: E402


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Regenerate MANIFEST.md from the tree.")
    ap.add_argument("--root", default=ROOT)
    ap.add_argument("--date", default=None, help="YYYY-MM-DD; defaults to the shipped date")
    args = ap.parse_args(argv)

    path = os.path.join(args.root, "MANIFEST.md")
    date = args.date or BM.date_of(open(path, encoding="utf-8", errors="replace").read())
    text = BM.render(BM.entries(args.root), date)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print(f"wrote {path}: {len(BM.entries(args.root))} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
