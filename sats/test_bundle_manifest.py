"""Gate: MANIFEST.md describes the tree it ships with, and the checker can fail.

The shipped manifest listed 190 files while the bundle carried 196: every file added
after the pack (the ledger resolver, its two tests, the evidence record, this slice's
registry and its test) was simply absent from the table of contents. A manifest that
omits files is worse than none, because it invites a reader to trust a list that is not
the list.

The last two tests build a throwaway tree and break it on purpose, so a checker that
always answers "identical" cannot pass this file.
"""

import os
import shutil
import tempfile
import unittest

import bundle_manifest as BM

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MANIFEST = os.path.join(ROOT, "MANIFEST.md")


class BundleManifestTests(unittest.TestCase):
    def test_manifest_matches_the_tree(self) -> None:
        d = BM.diff(ROOT, MANIFEST)
        self.assertEqual(
            d, {"missing": [], "extra": [], "size_changed": []},
            f"MANIFEST.md does not describe this tree: {d}",
        )

    def test_manifest_text_is_exactly_what_the_renderer_produces(self) -> None:
        with open(MANIFEST, "r", encoding="utf-8", errors="replace") as fh:
            shipped = fh.read()
        expected = BM.render(BM.entries(ROOT), BM.date_of(shipped))
        self.assertEqual(shipped.replace("\r\n", "\n"), expected)

    def test_total_line_matches_the_rows(self) -> None:
        rows = BM.entries(ROOT)
        with open(MANIFEST, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        total_line = [l for l in text.splitlines() if l.startswith("total: ")]
        self.assertEqual(len(total_line), 1, "manifest must carry exactly one total line")
        self.assertIn(f"{len(rows)} files", total_line[0])
        self.assertIn(f"{sum(s for _r, s in rows):,} bytes", total_line[0])

    def test_checker_notices_a_missing_file(self) -> None:
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "sats"))
        with open(os.path.join(d, "sats", "a.py"), "w", encoding="utf-8") as fh:
            fh.write("a\n")
        with open(os.path.join(d, "sats", "b.py"), "w", encoding="utf-8") as fh:
            fh.write("bb\n")
        manifest = os.path.join(d, "MANIFEST.md")
        with open(manifest, "w", encoding="utf-8") as fh:
            fh.write(BM.render(BM.entries(d), "2026-12-01"))
        self.assertEqual(BM.diff(d, manifest)["missing"], [])

        with open(os.path.join(d, "sats", "c.py"), "w", encoding="utf-8") as fh:
            fh.write("ccc\n")
        self.assertEqual(BM.diff(d, manifest)["missing"], ["sats/c.py"])

    def test_checker_notices_a_stale_size(self) -> None:
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        os.makedirs(os.path.join(d, "docs"))
        path = os.path.join(d, "docs", "x.md")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("one\n")
        manifest = os.path.join(d, "MANIFEST.md")
        with open(manifest, "w", encoding="utf-8") as fh:
            fh.write(BM.render(BM.entries(d), "2026-12-01"))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("one, and then rather more\n")
        self.assertEqual(BM.diff(d, manifest)["size_changed"], ["docs/x.md"])


if __name__ == "__main__":
    unittest.main()
