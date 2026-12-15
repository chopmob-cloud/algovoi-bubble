# SPDX-License-Identifier: Apache-2.0
"""test_gen_chain_table.py — the table generator's marker handling.

``tools/gen_chain_table.py`` rewrites only the region between its BEGIN and END
markers, so a regeneration must never touch the surrounding prose. These tests
pin that contract and the refusal paths, including the malformed inputs the
generator must never silently accept: a missing marker, an END before its BEGIN,
and duplicated markers (the first block is rewritten, the second is left intact
so the duplication is visible rather than silently collapsed).
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import gen_chain_table as G  # noqa: E402


def _doc(block="OLD", pre="P1\n", post="\nP2\n"):
    return pre + G.BEGIN + "\n" + block + "\n" + G.END + post


class RewriteMarkers(unittest.TestCase):
    def test_replaces_only_the_block_and_preserves_surrounding_prose(self):
        out = G.rewrite(_doc(block="OLD"), "NEW")
        self.assertIn("NEW", out)
        self.assertNotIn("OLD", out)
        self.assertTrue(out.startswith("P1\n"))
        self.assertTrue(out.endswith("\nP2\n"))

    def test_a_missing_begin_marker_is_refused(self):
        txt = _doc().replace(G.BEGIN, "no-begin-here")
        with self.assertRaises(SystemExit):
            G.rewrite(txt, "x")

    def test_a_missing_end_marker_is_refused(self):
        txt = _doc().replace(G.END, "no-end-here")
        with self.assertRaises(SystemExit):
            G.rewrite(txt, "x")

    def test_an_end_before_its_begin_is_refused(self):
        txt = "P\n" + G.END + "\nmid\n" + G.BEGIN + "\ntail\n"
        with self.assertRaises(SystemExit):
            G.rewrite(txt, "x")

    def test_duplicate_markers_rewrite_the_first_block_and_leave_the_rest(self):
        doc = ("A\n" + G.BEGIN + "\nOLD1\n" + G.END + "\nMID\n"
               + G.BEGIN + "\nOLD2\n" + G.END + "\nZ\n")
        out = G.rewrite(doc, "NEW1")
        self.assertIn("NEW1", out)          # first block rewritten
        self.assertNotIn("OLD1", out)
        self.assertIn("OLD2", out)          # second block untouched, so the
        self.assertIn("MID", out)           # duplication is visible, not collapsed
        self.assertTrue(out.startswith("A\n"))
        self.assertTrue(out.endswith("\nZ\n"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
