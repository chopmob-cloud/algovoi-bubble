# SPDX-License-Identifier: Apache-2.0
"""test_make_bubble_vectors.py — freeze-reproduce guard for the corpus generator.

The shipped corpus in ``vectors/bubble_vectors_v3.json`` is meant to be
regenerable from ``src/make_bubble_vectors.py``: the vector VALUES are frozen,
so re-running the generator must reproduce every family exactly. Only the
``frozen_under`` and ``note`` top-level fields legitimately differ, because they
record the toolchain and timestamp of whichever host last generated the file
(and the generator's line endings follow the host, CRLF on Windows).

This test regenerates the corpus in a throwaway directory and asserts the
``families`` block is deep-equal to the shipped one, so a change to the
generator that alters a value fails here rather than shipping a corpus the
docs no longer describe.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src"
SHIPPED = ROOT / "vectors" / "bubble_vectors_v3.json"


class FreezeReproduce(unittest.TestCase):
    def test_generator_reproduces_the_shipped_vector_values(self):
        if not SHIPPED.exists():
            self.skipTest("no shipped vectors to compare against")
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            for p in SRC.glob("*.py"):
                shutil.copy2(p, d / p.name)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(d)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            r = subprocess.run(
                [sys.executable, "make_bubble_vectors.py"],
                cwd=d, env=env, capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=180)
            if r.returncode != 0:
                self.fail("generator failed:\n" + r.stdout[-2000:] + r.stderr[-2000:])
            gen = json.loads((d / "bubble_vectors_v3.json").read_text(encoding="utf-8"))
            shipped = json.loads(SHIPPED.read_text(encoding="utf-8"))
            self.assertEqual(
                gen["families"], shipped["families"],
                "regenerated vector values differ from the shipped corpus")

    def test_shipped_corpus_records_its_freeze_toolchain(self):
        # The provenance block is present and names a cryptography version, so a
        # reader can see which toolchain froze the values.
        shipped = json.loads(SHIPPED.read_text(encoding="utf-8"))
        self.assertIn("frozen_under", shipped)
        self.assertIn("cryptography", shipped["frozen_under"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
