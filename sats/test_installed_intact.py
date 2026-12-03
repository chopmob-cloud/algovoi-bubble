"""T41: an installed package can be hand-edited and nothing notices. This notices.

`requirements.lock` pins what pip should install and the hash of what it downloaded. It says nothing
about what is on disk now: edit one byte of a `.py` in site-packages and every gate stays green, because
every gate imports the edited file. `pip --require-hashes` closes the window at install time only, and
this tree is deployed by `cp`.

The installer already recorded the answer. Every wheel install writes `dist-info/RECORD`: one line per
file, `path,sha256=<urlsafe-b64>,size`. Recomputing those hashes and comparing is a direct check that
the distribution on disk is the distribution that was installed - no network, no re-download, no
opinion about how it got there.

The gate is worth exactly as much as its negative control, so one test builds a distribution whose
RECORD does not match its file and requires the checker to name the file rather than return "ok".
"""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import os
import pathlib
import unittest

PINNED = ("cryptography",)   # the only runtime dependency this tree declares (requirements.lock)


def _b64_sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return base64.urlsafe_b64encode(h.digest()).rstrip(b"=").decode()


def verify_distribution(dist_info: pathlib.Path) -> dict:
    """Recompute every hash in RECORD. Returns counts plus the names of files that no longer match."""
    record = dist_info / "RECORD"
    base = dist_info.parent
    checked = 0
    mismatched: list[str] = []
    missing: list[str] = []
    unhashed = 0
    if not record.exists():
        return {"ok": False, "checked": 0, "mismatched": [], "missing": [str(record)],
                "unhashed": 0, "reason": "no RECORD"}
    text = record.read_text(encoding="utf-8", errors="replace")
    for row in csv.reader(io.StringIO(text)):
        if len(row) < 2 or not row[1].startswith("sha256="):
            unhashed += 1
            continue
        rel, want = row[0], row[1].split("=", 1)[1]
        target = base / rel
        if not target.exists():
            missing.append(rel)
            continue
        checked += 1
        if _b64_sha256(target) != want:
            mismatched.append(rel)
    return {"ok": not mismatched and not missing, "checked": checked, "mismatched": mismatched,
            "missing": missing, "unhashed": unhashed}


class InstalledTreeTests(unittest.TestCase):
    def test_the_pinned_dependency_on_disk_is_the_one_that_was_installed(self):
        import importlib.metadata as md
        for name in PINNED:
            with self.subTest(dist=name):
                try:
                    dist = md.distribution(name)
                except md.PackageNotFoundError:
                    self.skipTest(f"{name} is not installed in this interpreter")
                result = verify_distribution(pathlib.Path(dist._path))
                self.assertGreater(result["checked"], 0, f"{name}: RECORD carried no hashes to check")
                self.assertEqual(result["mismatched"], [],
                                 f"{name}: files changed after install: {result['mismatched'][:5]}")
                self.assertEqual(result["missing"], [],
                                 f"{name}: files recorded but absent: {result['missing'][:5]}")


class NegativeControlTests(unittest.TestCase):
    """A checker that cannot fail is a comment with a test decorator on it."""

    def _fake_dist(self, tmp: pathlib.Path, edit: bool = False) -> pathlib.Path:
        site = tmp / "site-packages"
        di = site / "demo-1.0.dist-info"
        pkg = site / "demo"
        pkg.mkdir(parents=True)
        di.mkdir(parents=True)
        body = pkg / "__init__.py"
        body.write_bytes(b'VALUE = "original"\n')
        good = hashlib.sha256(body.read_bytes()).digest()
        rec = (f"demo/__init__.py,sha256={base64.urlsafe_b64encode(good).rstrip(b'=').decode()},"
               f"{len(body.read_bytes())}\n"
               f"demo-1.0.dist-info/RECORD,,\n")
        (di / "RECORD").write_text(rec, encoding="utf-8")
        if edit:
            body.write_bytes(b'VALUE = "tampered"\n')   # same length, different bytes
        return di

    def test_a_clean_distribution_passes(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            di = self._fake_dist(pathlib.Path(tmp))
            result = verify_distribution(di)
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["checked"], 1)

    def test_an_edited_file_is_named(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            di = self._fake_dist(pathlib.Path(tmp), edit=True)
            result = verify_distribution(di)
            self.assertFalse(result["ok"], "a same-length edit slipped past the hash check")
            self.assertEqual(result["mismatched"], ["demo/__init__.py"])

    def test_a_deleted_file_is_named(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            di = self._fake_dist(pathlib.Path(tmp))
            (di.parent / "demo" / "__init__.py").unlink()
            result = verify_distribution(di)
            self.assertFalse(result["ok"])
            self.assertEqual(result["missing"], ["demo/__init__.py"])

    def test_no_record_is_not_a_pass(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            empty = pathlib.Path(tmp) / "x-1.0.dist-info"
            empty.mkdir()
            result = verify_distribution(empty)
            self.assertFalse(result["ok"], "a distribution with no RECORD must not be called intact")


if __name__ == "__main__":
    unittest.main()
