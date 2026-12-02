"""Gate for the citation check: no figure ships without its tool.

34 filenames cited in the reviewed pack's docs were absent from the pack — the driver that produced the
365-era table, the host-push tools, the estate itself. "Measured with X" is a reproducibility claim; if X
is not in the bundle the number is decoration, so the check must name both the missing tool and the doc
that cites it.

    scan(root, docs) -> {"cited": {name: [doc, ...]}, "missing": [name, ...], "present": int}
    main(argv) -> int      # argv is [root, doc, doc, ...]; 1 when anything is missing, 0 when clean
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

# Import the module under test. In a dispatch work directory it sits beside this file and wins the
# import; from inside the repository it has to be found. Appending keeps the local copy first.
_probe = os.getcwd()
for _ in range(6):
    _cand = os.path.join(_probe, "sats")
    if os.path.isfile(os.path.join(_cand, "referenced_files.py")):
        sys.path.append(_cand)
        break
    _probe = os.path.dirname(_probe)

import referenced_files as R


def fixture() -> tuple[str, str, str]:
    root = tempfile.mkdtemp()
    os.makedirs(os.path.join(root, "work", "g5"))
    for rel in ("good.py", "notes.md", "work/g5/push.py", "key.pub.pem"):
        full = os.path.join(root, rel)
        os.makedirs(os.path.dirname(full) or root, exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write("x\n")
    doc1 = os.path.join(root, "doc1.md")
    with open(doc1, "w", encoding="utf-8") as fh:
        fh.write("Measured with `good.py`, pushed with `work/g5/push.py`, and verified by `ghost.py`.\n"
                 "The plan is in notes.md; the key is key.pub.pem; nothing about python or sats here.\n")
    doc2 = os.path.join(root, "doc2.md")
    with open(doc2, "w", encoding="utf-8") as fh:
        fh.write("Also missing: `nowhere/tool.py` and a log `run.jsonl`.\n")
    return root, doc1, doc2


class ScanTests(unittest.TestCase):
    def test_a_missing_tool_is_named(self) -> None:
        root, d1, d2 = fixture()
        r = R.scan(root, [d1, d2])
        self.assertIn("ghost.py", r["missing"])

    def test_the_doc_that_cites_it_is_recorded(self) -> None:
        root, d1, d2 = fixture()
        r = R.scan(root, [d1, d2])
        self.assertEqual([os.path.basename(p) for p in r["cited"]["ghost.py"]], ["doc1.md"])

    def test_present_tools_are_counted_not_listed_as_missing(self) -> None:
        root, d1, d2 = fixture()
        r = R.scan(root, [d1, d2])
        for name in ("good.py", "notes.md", "key.pub.pem"):
            self.assertNotIn(name, r["missing"], name)
        self.assertGreaterEqual(r["present"], 3)

    def test_a_relative_path_citation_resolves(self) -> None:
        root, d1, _ = fixture()
        r = R.scan(root, [d1])
        self.assertNotIn("work/g5/push.py", r["missing"])
        self.assertNotIn("push.py", r["missing"])

    def test_a_path_that_does_not_exist_is_missing(self) -> None:
        root, _d1, d2 = fixture()
        r = R.scan(root, [d2])
        self.assertIn("nowhere/tool.py", r["missing"])

    def test_every_extension_is_checked(self) -> None:
        root, _d1, d2 = fixture()
        self.assertIn("run.jsonl", R.scan(root, [d2])["missing"])

    def test_plain_words_are_not_treated_as_filenames(self) -> None:
        root, d1, _ = fixture()
        r = R.scan(root, [d1])
        self.assertNotIn("python", r["missing"])
        self.assertNotIn("sats", r["missing"])

    def test_a_clean_tree_reports_nothing_missing(self) -> None:
        root = tempfile.mkdtemp()
        with open(os.path.join(root, "a.py"), "w", encoding="utf-8") as fh:
            fh.write("x\n")
        doc = os.path.join(root, "d.md")
        with open(doc, "w", encoding="utf-8") as fh:
            fh.write("See a.py.\n")
        self.assertEqual(R.scan(root, [doc])["missing"], [])

    def test_the_same_missing_name_cited_twice_is_listed_once(self) -> None:
        root, d1, d2 = fixture()
        with open(d2, "a", encoding="utf-8") as fh:
            fh.write("Again `ghost.py`.\n")
        r = R.scan(root, [d1, d2])
        self.assertEqual(r["missing"].count("ghost.py"), 1)
        self.assertEqual(len(r["cited"]["ghost.py"]), 2)


class ExceptionTests(unittest.TestCase):
    """A citation may be excused only by name, in a file that says why — never by silence."""

    def test_an_excepted_name_is_not_missing(self) -> None:
        root, d1, d2 = fixture()
        exc = os.path.join(tempfile.mkdtemp(), "REFERENCED-FILES.md")
        with open(exc, "w", encoding="utf-8") as fh:
            fh.write("| name | disposition |\n|---|---|\n| `ghost.py` | not in this bundle: retired |\n")
        r = R.scan(root, [d1, d2], R.load_exceptions(exc))
        self.assertNotIn("ghost.py", r["missing"])
        self.assertIn("ghost.py", r["excepted"])

    def test_excepting_one_name_does_not_excuse_another(self) -> None:
        root, d1, d2 = fixture()
        exc = os.path.join(tempfile.mkdtemp(), "REFERENCED-FILES.md")
        with open(exc, "w", encoding="utf-8") as fh:
            fh.write("| name | disposition |\n|---|---|\n| `ghost.py` | retired |\n")
        r = R.scan(root, [d1, d2], R.load_exceptions(exc))
        self.assertIn("nowhere/tool.py", r["missing"])

    def test_the_table_skips_headers_and_separators(self) -> None:
        exc = os.path.join(tempfile.mkdtemp(), "REFERENCED-FILES.md")
        with open(exc, "w", encoding="utf-8") as fh:
            fh.write("| name | disposition |\n|---|---|\n| a.py | x |\n")
        self.assertEqual(R.load_exceptions(exc), {"a.py"})


class CliTests(unittest.TestCase):
    def test_cli_exits_one_when_something_is_missing(self) -> None:
        root, d1, d2 = fixture()
        self.assertEqual(R.main([root, d1, d2]), 1)

    def test_cli_honours_the_exceptions_file(self) -> None:
        root, d1, d2 = fixture()
        exc = os.path.join(tempfile.mkdtemp(), "REFERENCED-FILES.md")
        with open(exc, "w", encoding="utf-8") as fh:
            fh.write("| name | disposition |\n|---|---|\n| `ghost.py` | retired |\n"
                     "| `nowhere/tool.py` | other repo |\n| `run.jsonl` | never written |\n")
        self.assertEqual(R.main(["--exceptions", exc, root, d1, d2]), 0)

    def test_cli_still_fails_when_a_name_is_unexcused(self) -> None:
        root, d1, d2 = fixture()
        exc = os.path.join(tempfile.mkdtemp(), "REFERENCED-FILES.md")
        with open(exc, "w", encoding="utf-8") as fh:
            fh.write("| name | disposition |\n|---|---|\n| `ghost.py` | retired |\n")
        self.assertEqual(R.main(["--exceptions", exc, root, d1, d2]), 1)

    def test_cli_exits_zero_when_clean(self) -> None:
        root = tempfile.mkdtemp()
        with open(os.path.join(root, "a.py"), "w", encoding="utf-8") as fh:
            fh.write("x\n")
        doc = os.path.join(root, "d.md")
        with open(doc, "w", encoding="utf-8") as fh:
            fh.write("See a.py.\n")
        self.assertEqual(R.main([root, doc]), 0)


class JsonTests(unittest.TestCase):
    """`--json` is what lets the release report count citations instead of quoting a sentence."""

    def _tree(self):
        root = tempfile.mkdtemp()
        with open(os.path.join(root, "a.py"), "w", encoding="utf-8") as fh:
            fh.write("x\n")
        doc = os.path.join(root, "d.md")
        with open(doc, "w", encoding="utf-8") as fh:
            fh.write("See a.py.\n")
        return root, doc

    def _run(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = R.main(list(argv))
        return rc, buf.getvalue()

    def test_json_is_one_object_with_the_counts(self):
        root, doc = self._tree()
        rc, out = self._run([root, doc, "--json"])
        self.assertEqual(rc, 0)
        d = json.loads(out)
        self.assertEqual(set(d), {"ok", "counts", "missing"})
        self.assertEqual(set(d["counts"]), {"present", "missing", "excepted"})
        self.assertEqual(d["counts"]["present"], 1)
        self.assertEqual(d["counts"]["missing"], 0)

    def test_a_missing_reference_counts_and_fails(self):
        root, doc = self._tree()
        with open(doc, "w", encoding="utf-8") as fh:
            fh.write("See a.py and gone.py.\n")
        rc, out = self._run([root, doc, "--json"])
        self.assertEqual(rc, 1)
        d = json.loads(out)
        self.assertFalse(d["ok"])
        self.assertEqual(d["counts"]["missing"], 1)
        self.assertEqual(d["missing"], ["gone.py"])

    def test_the_exit_code_does_not_change_with_the_format(self):
        root, doc = self._tree()
        self.assertEqual(self._run([root, doc])[0], self._run([root, doc, "--json"])[0])
        with open(doc, "w", encoding="utf-8") as fh:
            fh.write("See gone.py.\n")
        self.assertEqual(self._run([root, doc])[0], 1)
        self.assertEqual(self._run([root, doc, "--json"])[0], 1)

    def test_text_mode_still_prints_prose(self):
        root, doc = self._tree()
        rc, out = self._run([root, doc])
        self.assertEqual(rc, 0)
        with self.assertRaises(ValueError):
            json.loads(out)
        self.assertIn("Present: 1", out)
