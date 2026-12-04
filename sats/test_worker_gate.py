"""The gate's own arithmetic is a published claim, so it is tested like one.

`worker_gate.py` prints `N/N passed, ... excluded`, and that line is quoted verbatim in README.md and
docs/SECURITY-VALIDATION.md. A skipped test is not a passed test: counting it inside the numerator
publishes a figure that the suite's own `OK (skipped=1)` line, printed immediately above it in the same
log, contradicts.

The module docstring also promises to print "what was run, and what was skipped and why". `EXCLUDED`
is the module-level exclusion dict and is empty; a test that skips itself through `checkout.require_*()`
or a platform `skipIf` appears only in `result.skipped`. Both halves are asserted here.
"""

from __future__ import annotations

import io
import unittest

import worker_gate


def _result_of(case: type) -> unittest.TestResult:
    suite = unittest.TestLoader().loadTestsFromTestCase(case)
    return unittest.TextTestRunner(stream=io.StringIO(), verbosity=0).run(suite)


def _one_pass_one_skip() -> type:
    class Case(unittest.TestCase):
        def test_passes(self) -> None:
            pass

        @unittest.skip("a platform property this host does not have")
        def test_skipped(self) -> None:
            pass

    return Case


def _all_outcomes() -> type:
    class Case(unittest.TestCase):
        def test_passes(self) -> None:
            pass

        def test_fails(self) -> None:
            self.assertTrue(False)

        def test_errors(self) -> None:
            raise RuntimeError("boom")

        @unittest.skip("platform")
        def test_skipped(self) -> None:
            pass

    return Case


class TallyTests(unittest.TestCase):
    def test_a_skipped_test_is_not_counted_as_a_pass(self) -> None:
        result = _result_of(_one_pass_one_skip())
        t = worker_gate.tally(result, result.testsRun)
        self.assertEqual(t["total"], 2)
        self.assertEqual(t["skipped"], 1)
        self.assertEqual(t["passed"], 1,
                         "a skipped test was counted as a pass; the published N/N would be false")
        self.assertEqual(t["failed"], 0)
        self.assertEqual(t["errored"], 0)

    def test_failures_and_errors_are_not_passes_either(self) -> None:
        result = _result_of(_all_outcomes())
        t = worker_gate.tally(result, result.testsRun)
        self.assertEqual(t["total"], 4)
        self.assertEqual(t["passed"], 1)
        self.assertEqual(t["failed"], 1)
        self.assertEqual(t["errored"], 1)
        self.assertEqual(t["skipped"], 1)

    def test_the_parts_add_up_to_the_total(self) -> None:
        result = _result_of(_all_outcomes())
        t = worker_gate.tally(result, result.testsRun)
        self.assertEqual(t["passed"] + t["failed"] + t["errored"] + t["skipped"], t["total"])


class SummaryTests(unittest.TestCase):
    def test_the_line_states_the_skip_separately_from_the_pass_count(self) -> None:
        result = _result_of(_one_pass_one_skip())
        line = worker_gate.summary(result, result.testsRun, {})
        self.assertIn("1/2 passed", line)
        self.assertIn("1 skipped", line)
        self.assertIn("0 excluded", line)
        self.assertIn("PASS", line)

    def test_a_failure_makes_the_verdict_fail(self) -> None:
        result = _result_of(_all_outcomes())
        line = worker_gate.summary(result, result.testsRun, {})
        self.assertIn("FAIL", line)
        self.assertIn("1/4 passed", line)

    def test_every_skip_is_named_with_its_reason(self) -> None:
        """The docstring promises 'what was skipped and why', not just a count."""
        result = _result_of(_one_pass_one_skip())
        reasons = worker_gate.skip_reasons(result)
        self.assertEqual(len(reasons), 1)
        name, why = reasons[0]
        self.assertIn("test_skipped", name)
        self.assertEqual(why, "a platform property this host does not have")

    def test_no_skips_means_no_reasons(self) -> None:
        class Clean(unittest.TestCase):
            def test_passes(self) -> None:
                pass

        self.assertEqual(worker_gate.skip_reasons(_result_of(Clean)), [])


if __name__ == "__main__":
    unittest.main()
