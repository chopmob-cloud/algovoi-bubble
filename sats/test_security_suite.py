"""Gate for security_suite.py — a security run that measured nothing is not a pass.

Run from sats/:  python -W ignore -m unittest test_security_suite
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

import security_suite as S

PY = sys.executable
HERE = os.path.dirname(os.path.abspath(__file__))


def suite(label, code):
    return (label, [PY, "-c", code])


class SuiteTests(unittest.TestCase):
    def test_a_clean_summary_is_a_pass_with_its_count(self) -> None:
        res = S.run([suite("fake", "print('SUMMARY: 4/4 blocked')")])
        self.assertTrue(res["ok"])
        self.assertEqual(res["blocked"], 4)
        self.assertTrue(res["counted"])

    def test_a_silent_suite_fails_even_with_exit_zero(self) -> None:
        res = S.run([suite("mute", "pass")])
        self.assertFalse(res["ok"])
        self.assertIn("printed nothing", "; ".join(res["suites"][0]["problems"]))

    def test_a_suite_that_ran_no_tests_fails(self) -> None:
        res = S.run([suite("empty", "print('Ran 0 tests\\nNO TESTS RAN')")])
        self.assertFalse(res["ok"])
        self.assertIn("ran no tests", "; ".join(res["suites"][0]["problems"]))

    def test_a_nonzero_exit_is_a_failure_named_by_its_code(self) -> None:
        res = S.run([suite("bad", "print('boom'); raise SystemExit(1)")])
        self.assertFalse(res["ok"])
        self.assertIn("exit 1", "; ".join(res["suites"][0]["problems"]))

    def test_a_partial_block_report_is_a_breach(self) -> None:
        res = S.run([suite("leaky", "print('SUMMARY: 3/5 blocked')")])
        self.assertFalse(res["ok"])
        self.assertEqual(res["suites"][0]["breaches"], 2)

    def test_a_passing_suite_that_reports_no_count_is_still_a_passing_suite(self) -> None:
        """`test_e2e_attacks` blocks ten attacks and prints no SUMMARY.

        Its silence about the count is not a fault in the suite — it is a fact about the measurement,
        recorded by `counted`, not by calling a green suite FAIL.
        """
        res = S.run([suite("no-summary", "print('Ran 10 tests'); print('OK')")])
        self.assertTrue(res["suites"][0]["ok"], "a green suite with no SUMMARY is not a failure")
        self.assertFalse(res["counted"])
        self.assertFalse(res["ok"], "a run in which nothing was measured is not a pass")

    def test_one_bad_suite_condemns_the_run(self) -> None:
        res = S.run([suite("good", "print('SUMMARY: 2/2 blocked')"),
                     suite("mute", "pass")])
        self.assertFalse(res["ok"])
        self.assertEqual(res["blocked"], 2, "the surviving count is still reported")

    def test_no_count_anywhere_is_inconclusive_not_pass(self) -> None:
        res = S.run([suite("unmeasured", "print('all good')")])
        self.assertFalse(res["counted"])
        self.assertFalse(res["ok"])

    def test_no_suites_at_all_is_not_a_pass(self) -> None:
        res = S.run([])
        self.assertFalse(res["ok"])


class StreamTests(unittest.TestCase):
    """unittest writes its own report to stderr; stdout-only capture calls a passing suite silent."""

    def test_a_suite_that_reports_on_stderr_is_not_silent(self) -> None:
        res = S.run([suite("stderr", "import sys; sys.stderr.write('SUMMARY: 2/2 blocked\\n')")])
        self.assertFalse(res["suites"][0]["quiet"], "stderr is output, not silence")
        self.assertTrue(res["ok"])
        self.assertEqual(res["blocked"], 2)

    def test_no_tests_ran_on_stderr_still_fails(self) -> None:
        res = S.run([suite("stderr-empty", "import sys; sys.stderr.write('Ran 0 tests\\nNO TESTS RAN\\n')")])
        self.assertFalse(res["ok"])
        self.assertIn("ran no tests", "; ".join(res["suites"][0]["problems"]))


class ScriptTests(unittest.TestCase):
    """Running the module as a script must print and must not exit 0 having said nothing."""

    def test_running_as_a_script_prints_a_pass_verdict(self) -> None:
        script = os.path.join(tempfile.mkdtemp(), "clean_gate.py")
        open(script, "w", encoding="utf-8").write("print('SUMMARY: 2/2 blocked')\n")
        r = subprocess.run([PY, "security_suite.py", "ok=%s %s" % (PY, script)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("PASS", r.stdout)

    def test_the_script_reports_the_attack_count_it_saw(self) -> None:
        """A verdict without the number is a claim without evidence: "7/7 blocked" must appear."""
        script = os.path.join(tempfile.mkdtemp(), "seven.py")
        open(script, "w", encoding="utf-8").write("print('SUMMARY: 7/7 blocked')\n")
        r = subprocess.run([PY, "security_suite.py", "seven=%s %s" % (PY, script)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("7/7", r.stdout)
        self.assertIn("7", r.stdout.split("PASS")[-1] if "PASS" in r.stdout else r.stdout)

    def test_running_as_a_script_says_inconclusive_and_exits_one(self) -> None:
        script = os.path.join(tempfile.mkdtemp(), "mute_gate.py")
        open(script, "w", encoding="utf-8").write("pass\n")
        r = subprocess.run([PY, "security_suite.py", "mute=%s %s" % (PY, script)],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn("INCONCLUSIVE", r.stdout)


class MainTests(unittest.TestCase):
    def test_main_returns_zero_on_a_clean_run(self) -> None:
        script = os.path.join(tempfile.mkdtemp(), "clean_gate.py")
        open(script, "w", encoding="utf-8").write("print('SUMMARY: 1/1 blocked')\n")
        self.assertEqual(S.main(["ok=%s %s" % (PY, script)]), 0)

    def test_main_returns_one_when_unmeasured(self) -> None:
        script = os.path.join(tempfile.mkdtemp(), "mute_gate.py")
        open(script, "w", encoding="utf-8").write("pass\n")
        self.assertEqual(S.main(["mute=%s %s" % (PY, script)]), 1)

    def test_main_rejects_a_malformed_argument(self) -> None:
        self.assertEqual(S.main(["no-equals-sign"]), 2)


class WorkingDirectoryTests(unittest.TestCase):
    """The suites are modules beside this file: the run must not depend on where it was started.

    A relative command is the cheapest honest probe — it succeeds only if the child ran in the module's
    directory — and it costs nothing, unlike re-running the real security suites to prove the same point.
    """

    def test_suites_run_in_the_modules_directory(self) -> None:
        probe = ("probe", [PY, "-c",
                           "open('security_suite.py').close(); print('SUMMARY: 1/1 blocked')"])
        elsewhere = tempfile.mkdtemp()
        cwd = os.getcwd()
        try:
            os.chdir(elsewhere)
            res = S.run([probe])
        finally:
            os.chdir(cwd)
        self.assertTrue(res["ok"], res["suites"][0]["problems"])
        self.assertEqual(res["blocked"], 1)



class JsonTests(unittest.TestCase):
    """The run must be countable by a program, not only readable by a person.

    A reader of the text gets "PASS (10/10 blocked)"; the pipeline that decides whether to ship needs
    the same claim as numbers, in one object, on stdout, with nothing else mixed into it.
    """

    def _run_json(self, *suites):
        argv = [PY, "security_suite.py", "--json"] + list(suites)
        return subprocess.run(argv, capture_output=True, text=True)

    def test_json_mode_prints_one_object_and_nothing_else(self) -> None:
        good = os.path.join(tempfile.mkdtemp(), "g.py")
        open(good, "w", encoding="utf-8").write("print('SUMMARY: 2/2 blocked')\n")
        r = self._run_json("good=%s %s" % (PY, good))
        self.assertEqual(r.returncode, 0)
        doc = json.loads(r.stdout)  # the whole stream must be the document
        self.assertTrue(doc["ok"])
        self.assertTrue(doc["counted"])

    def test_json_counts_are_numbers_and_agree_with_the_suites(self) -> None:
        d = tempfile.mkdtemp()
        a = os.path.join(d, "a.py"); open(a, "w", encoding="utf-8").write("print('SUMMARY: 4/4 blocked')\n")
        b = os.path.join(d, "b.py"); open(b, "w", encoding="utf-8").write("print('SUMMARY: 6/6 blocked')\n")
        r = self._run_json("a=%s %s" % (PY, a), "b=%s %s" % (PY, b))
        doc = json.loads(r.stdout)
        self.assertEqual(doc["counts"]["suites"], 2)
        self.assertEqual(doc["counts"]["green"], 2)
        self.assertEqual(doc["counts"]["red"], 0)
        self.assertEqual(doc["counts"]["attempted"], 10)
        self.assertEqual(doc["counts"]["blocked"], 10)
        self.assertEqual(sum(s["attempted"] for s in doc["suites"]), doc["counts"]["attempted"])
        for key in ("attempted", "blocked"):
            self.assertIsInstance(doc["counts"][key], int, key)

    def test_json_mode_keeps_the_exit_code_inconclusive_runs_earn(self) -> None:
        mute = os.path.join(tempfile.mkdtemp(), "m.py"); open(mute, "w", encoding="utf-8").write("pass\n")
        r = self._run_json("mute=%s %s" % (PY, mute))
        self.assertEqual(r.returncode, 1)
        doc = json.loads(r.stdout)
        self.assertFalse(doc["ok"])
        self.assertFalse(doc["counted"])
        self.assertEqual(doc["counts"]["red"], 1)

    def test_a_failing_suite_is_counted_red_not_dropped(self) -> None:
        d = tempfile.mkdtemp()
        good = os.path.join(d, "g.py"); open(good, "w", encoding="utf-8").write("print('SUMMARY: 1/1 blocked')\n")
        bad = os.path.join(d, "b.py"); open(bad, "w", encoding="utf-8").write("print('boom'); raise SystemExit(1)\n")
        r = self._run_json("good=%s %s" % (PY, good), "bad=%s %s" % (PY, bad))
        doc = json.loads(r.stdout)
        self.assertEqual(doc["counts"]["green"], 1)
        self.assertEqual(doc["counts"]["red"], 1)
        self.assertFalse(doc["ok"])

    def test_text_mode_is_unchanged_by_the_flag(self) -> None:
        good = os.path.join(tempfile.mkdtemp(), "g.py"); open(good, "w", encoding="utf-8").write("print('SUMMARY: 3/3 blocked')\n")
        r = subprocess.run([PY, "security_suite.py", "good=%s %s" % (PY, good)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn("PASS", r.stdout)
        self.assertTrue(r.stdout.startswith("good:"), r.stdout[:80])


if __name__ == "__main__":
    unittest.main()
