"""Gate for the diagnostic: a report about the estate that cannot flatter it.

A diagnostic that says "everything is fine" is worthless, so the gate builds a fixture with a known
answer — one module that is wired in, one that is only imported by its own test, one with no test at
all — and requires the diagnostic to say exactly that.

    inventory(root) -> {"modules": [...], "wired": [...], "inert": [...], "untested": [...], "tests": int}
    report(root)    -> {"inventory": ..., "claims": int, "generated_by": str, "findings": [...]}

`wired` means some non-test module imports it. `inert` means nothing but tests import it — which is the
state of every module built tonight, and the single most important thing an operator needs to see.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

import diagnose as D


def make_tree() -> str:
    root = tempfile.mkdtemp()
    files = {
        "core.py": "VALUE = 1\n",
        "user.py": "import core\n\ndef f():\n    return core.VALUE\n",
        "orphan.py": "X = 2\n",
        "test_core.py": "import core\n",
        "test_orphan.py": "import orphan\n",
        "notes.md": "not python\n",
    }
    for name, body in files.items():
        open(os.path.join(root, name), "w", encoding="utf-8").write(body)
    return root


class InventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = make_tree()
        self.inv = D.inventory(self.root)

    def test_modules_are_listed_sorted_and_python_only(self) -> None:
        self.assertEqual(self.inv["modules"], ["core.py", "orphan.py", "user.py"])

    def test_a_module_imported_by_another_module_is_wired(self) -> None:
        self.assertIn("core.py", self.inv["wired"])

    def test_a_module_only_its_test_imports_is_inert(self) -> None:
        self.assertIn("orphan.py", self.inv["inert"])

    def test_a_module_with_no_test_at_all_is_reported(self) -> None:
        self.assertIn("user.py", self.inv["untested"])

    def test_the_partition_is_exact(self) -> None:
        buckets = self.inv["wired"] + self.inv["inert"] + self.inv["untested"]
        self.assertEqual(sorted(buckets), self.inv["modules"])
        self.assertEqual(len(buckets), len(set(buckets)), "a module appears in two buckets")

    def test_the_test_count_is_right(self) -> None:
        self.assertEqual(self.inv["tests"], 2)

    def test_a_missing_root_is_refused(self) -> None:
        with self.assertRaises(D.DiagnoseError):
            D.inventory(os.path.join(self.root, "nope"))


class ReportTests(unittest.TestCase):
    def test_the_report_is_json_serialisable(self) -> None:
        r = D.report(make_tree())
        json.dumps(r)

    def test_the_report_carries_findings_not_just_counts(self) -> None:
        r = D.report(make_tree())
        self.assertTrue(r["findings"])
        self.assertTrue(all(isinstance(f, str) and f for f in r["findings"]))

    def test_an_inert_module_produces_a_finding(self) -> None:
        r = D.report(make_tree())
        self.assertTrue(any("orphan.py" in f for f in r["findings"]),
                        "an inert module must be named in the findings, not just counted")

    def test_the_report_says_what_produced_it(self) -> None:
        self.assertIn("generated_by", D.report(make_tree()))
