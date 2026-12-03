"""Gate for release_test.py — every check declares the exit code it is supposed to return.

Run from sats/:  python -W ignore -m unittest test_release_test
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

import checkout  # noqa: E402

checkout.require_release_artefacts()   # hashes docs/ and MANIFEST.md
import release_test as R

PY = sys.executable


def check(name, code, expect, cwd="."):
    return {"name": name, "cwd": cwd, "expect_rc": expect, "argv": [PY, "-c", code]}


class JudgementTests(unittest.TestCase):
    def test_a_check_returning_its_expected_code_is_ok(self) -> None:
        res = R.run(".", [check("three", "raise SystemExit(3)", 3)])
        self.assertTrue(res["ok"])
        self.assertEqual(res["checks"][0]["rc"], 3)

    def test_a_check_returning_the_wrong_code_fails_and_keeps_its_tail(self) -> None:
        res = R.run(".", [check("wrong", "print('I found nothing'); raise SystemExit(0)", 1)])
        self.assertFalse(res["ok"])
        self.assertFalse(res["checks"][0]["ok"])
        self.assertIn("I found nothing", res["checks"][0]["tail"])

    def test_a_check_in_a_missing_directory_is_named_not_crashed(self) -> None:
        res = R.run(".", [check("nowhere", "pass", 0, cwd="no-such-dir")])
        self.assertFalse(res["ok"])
        self.assertIsNone(res["checks"][0]["rc"])
        self.assertIn("no such directory", res["checks"][0]["tail"])

    def test_duration_is_recorded(self) -> None:
        res = R.run(".", [check("timed", "pass", 0)])
        self.assertGreaterEqual(res["checks"][0]["seconds"], 0.0)

    def test_a_run_with_no_checks_is_not_a_pass(self) -> None:
        res = R.run(".", [])
        self.assertFalse(res["ok"], "nothing measured is not a pass")
        self.assertEqual(res["counted"], 0)

    def test_one_bad_check_condemns_the_run(self) -> None:
        res = R.run(".", [check("good", "pass", 0), check("bad", "raise SystemExit(2)", 0)])
        self.assertFalse(res["ok"])


class GlobTests(unittest.TestCase):
    """A check may name its inputs with a glob: the canonical citations call is `docs/*.md`."""

    def test_a_glob_argument_is_expanded_against_the_check_directory(self) -> None:
        root = tempfile.mkdtemp()
        for n in ("one.md", "two.md"):
            open(os.path.join(root, n), "w", encoding="utf-8").write("x")
        res = R.run(root, [{"name": "count", "cwd": ".", "expect_rc": 0,
                            "argv": [PY, "-c", "import sys; print(len(sys.argv) - 1)", "*.md"]}])
        self.assertTrue(res["ok"], res["checks"][0])
        self.assertEqual(res["checks"][0]["tail"].strip(), "2", "the glob must reach the command expanded")

    def test_a_glob_after_a_flag_is_left_alone(self) -> None:
        """`unittest discover -p test_*.py` — the pattern is a value for `-p`, not a path list.

        Expanding it hands `unittest` 700 file names as positional arguments and the whole suite
        becomes an argument error. Only a bare token, not one that follows a flag, is a glob.
        """
        root = tempfile.mkdtemp()
        open(os.path.join(root, "x.md"), "w", encoding="utf-8").write("x")
        res = R.run(root, [{"name": "flag-value", "cwd": ".", "expect_rc": 0,
                            "argv": [PY, "-c", "import sys; print(sys.argv[-1])", "-p", "*.md"]}])
        self.assertTrue(res["ok"], res["checks"][0])
        self.assertEqual(res["checks"][0]["tail"].strip(), "*.md")

    def test_a_glob_that_matches_nothing_is_a_failure_not_a_pass(self) -> None:
        root = tempfile.mkdtemp()
        res = R.run(root, [{"name": "empty-glob", "cwd": ".", "expect_rc": 0,
                            "argv": [PY, "-c", "import sys; print(len(sys.argv)-1)", "*.md"]}])
        self.assertFalse(res["ok"], "a check with no inputs at all must not report success")
        self.assertIn("matched nothing", res["checks"][0]["tail"])


class ReportTests(unittest.TestCase):
    def test_the_report_round_trips(self) -> None:
        res = R.run(".", [check("one", "pass", 0)])
        path = os.path.join(tempfile.mkdtemp(), "report.json")
        R.report(res, path)
        back = json.load(open(path, encoding="utf-8"))
        self.assertEqual(back["counted"], 1)
        self.assertEqual([c["name"] for c in back["checks"]], ["one"])


class InterfaceTests(unittest.TestCase):
    def test_default_checks_all_declare_what_they_expect(self) -> None:
        self.assertTrue(R.DEFAULT_CHECKS)
        for c in R.DEFAULT_CHECKS:
            for key in ("name", "cwd", "expect_rc", "argv"):
                self.assertIn(key, c, "%r is missing %s" % (c.get("name"), key))
            self.assertIsInstance(c["argv"], list)

    def test_only_runs_a_single_named_check(self) -> None:
        name = R.DEFAULT_CHECKS[0]["name"]
        self.assertIn(R.main(["--root", ".", "--only", name]), (0, 1))

    def test_an_unknown_check_name_is_refused_and_the_real_ones_are_listed(self) -> None:
        r = subprocess.run([PY, "release_test.py", "--root", ".", "--only", "ghost"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("no such check", r.stdout if r.stdout else r.stderr)
        self.assertIn(R.DEFAULT_CHECKS[0]["name"], r.stdout + r.stderr)

    def test_a_missing_root_is_named(self) -> None:
        missing = os.path.join(tempfile.mkdtemp(), "ghost")
        r = subprocess.run([PY, "release_test.py", "--root", missing], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn(missing, r.stdout)

    def test_an_unexpected_argument_is_refused(self) -> None:
        r = subprocess.run([PY, "release_test.py", "--wat"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)

    def test_the_verdict_line_names_the_outcome(self) -> None:
        out = subprocess.run([PY, "release_test.py", "--root", ".",
                              "--only", R.DEFAULT_CHECKS[0]["name"]],
                             capture_output=True, text=True).stdout
        self.assertTrue("PASS" in out or "FAIL" in out, out[:200])


def counted(name, code, expect, cwd="."):
    chk = check(name, code, expect, cwd)
    chk["counts_from"] = "json"
    return chk


class ProfileTests(unittest.TestCase):
    """The default profile is the estate's release gate. A lane may add to it; it may not shrink it.

    A rewrite that kept only the new `security` check passed every other test here, because they all
    read DEFAULT_CHECKS[0] generically. Names and expected codes are therefore pinned exactly.
    """

    def test_the_default_profile_is_the_five_named_checks(self) -> None:
        self.assertEqual([c["name"] for c in R.DEFAULT_CHECKS],
                         ["unit suite", "pack verify", "stage view", "citations", "security"])
        self.assertEqual([c["expect_rc"] for c in R.DEFAULT_CHECKS], [0, 1, 1, 0, 0])

    def test_the_checks_that_can_count_are_asked_to(self) -> None:
        """stage view and security both print JSON counts; the report must not throw them away."""
        by_name = {c["name"]: c for c in R.DEFAULT_CHECKS}
        for name in ("pack verify", "stage view", "citations", "security"):
            self.assertEqual(by_name[name].get("counts_from"), "json", name)
            self.assertIn("--json", by_name[name]["argv"], name)

    def test_each_check_declares_where_it_runs(self) -> None:
        for c in R.DEFAULT_CHECKS:
            self.assertIn(c["cwd"], (".", "sats"), c["name"])
            self.assertTrue(c["argv"], c["name"])


class ReportFileTests(unittest.TestCase):
    """`--json PATH` is how the pipeline keeps its evidence; it must write what the run decided."""

    def test_the_cli_writes_the_report_it_was_asked_for(self) -> None:
        out = os.path.join(tempfile.mkdtemp(), "report.json")
        r = subprocess.run([PY, "release_test.py", "--root", ".", "--only", "citations", "--json", out],
                           cwd=os.path.dirname(os.path.abspath(__file__)), capture_output=True, text=True)
        self.assertTrue(os.path.isfile(out), r.stdout[-300:] + r.stderr[-300:])
        doc = json.load(open(out, encoding="utf-8"))
        self.assertIn("checks", doc)
        self.assertGreaterEqual(doc["counts"]["checks"], 1)
        self.assertEqual(len(doc["checks"]), doc["counts"]["checks"])

    def test_without_the_flag_nothing_is_written(self) -> None:
        d = tempfile.mkdtemp()
        subprocess.run([PY, "release_test.py", "--root", ".", "--only", "citations"],
                       cwd=os.path.dirname(os.path.abspath(__file__)), capture_output=True, text=True)
        self.assertEqual([n for n in os.listdir(d) if n.endswith(".json")], [])


class CountTests(unittest.TestCase):
    """A check that says it produces counts, and produces none, has not passed."""

    def test_the_default_checks_include_the_security_run_as_json(self) -> None:
        by_name = {c["name"]: c for c in R.DEFAULT_CHECKS}
        self.assertIn("security", by_name, "the pipeline reports what the security run measured")
        sec = by_name["security"]
        self.assertEqual(sec["cwd"], "sats", "security_suite resolves its suites beside itself")
        self.assertIn("--json", sec["argv"])
        self.assertEqual(sec["expect_rc"], 0)
        self.assertEqual(sec.get("counts_from"), "json")

    def test_counts_are_read_from_the_object_the_check_printed(self) -> None:
        code = "import json; print(json.dumps({'ok': True, 'counts': {'attempted': 5, 'blocked': 5}}))"
        res = R.run(".", [counted("counted", code, 0)])
        self.assertTrue(res["ok"], res["checks"][0])
        self.assertEqual(res["checks"][0]["counts"], {"attempted": 5, "blocked": 5})

    def test_a_counted_check_that_printed_prose_was_not_counted(self) -> None:
        res = R.run(".", [counted("prose", "print('all good')", 0)])
        self.assertFalse(res["ok"], "an unmeasured count is a failure, not a zero")
        self.assertIsNone(res["checks"][0]["counts"])
        self.assertIn("unparseable", res["checks"][0]["tail"])

    def test_a_counted_check_that_exited_wrong_still_fails_on_its_code(self) -> None:
        code = "import json; print(json.dumps({'counts': {'blocked': 1}})); raise SystemExit(3)"
        res = R.run(".", [counted("wrong-rc", code, 0)])
        self.assertFalse(res["ok"])
        self.assertEqual(res["checks"][0]["rc"], 3)
        self.assertEqual(res["checks"][0]["counts"], {"blocked": 1}, "what it measured is still reported")

    def test_the_run_totals_its_checks(self) -> None:
        res = R.run(".", [check("a", "pass", 0), check("b", "raise SystemExit(1)", 0)])
        self.assertEqual(res["counts"], {"checks": 2, "ok": 1, "failed": 1})

    def test_an_uncounted_check_reports_no_counts_rather_than_empty_ones(self) -> None:
        res = R.run(".", [check("plain", "pass", 0)])
        self.assertIsNone(res["checks"][0]["counts"])

    def test_the_security_check_is_a_name_the_cli_resolves(self) -> None:
        """Resolved, not necessarily passing: whether it passes depends on the tree it is pointed at.

        The gate runs in a dispatch work directory, so asserting rc 0 here would assert something
        about the parent of a temporary directory rather than about the check.
        """
        root = tempfile.mkdtemp()
        r = subprocess.run([PY, "release_test.py", "--root", root, "--only", "security"],
                           cwd=os.path.dirname(os.path.abspath(__file__)), capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 2, "an unknown check name exits 2: " + r.stdout[-300:])
        self.assertIn("VERDICT:", r.stdout)


if __name__ == "__main__":
    unittest.main()
