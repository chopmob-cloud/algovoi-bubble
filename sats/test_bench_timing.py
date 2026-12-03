"""T9: bench — a timing harness that can fail, on operations that exist.

Two traps in a benchmark, and this gate is built against both:

1. **A number nobody compares to anything.** A median is not evidence of anything until it is held
   against a ceiling. Every operation here carries one, and the gate asserts the ceiling was applied
   rather than printed.
2. **A harness that cannot go red.** Timing harnesses are the easiest thing in a repo to make green:
   measure something, print it, pass. So the harness takes an injectable operation map, and the gate
   feeds it an operation deliberately slowed past *its* ceiling and requires the report to say so.

Ceilings are deliberately loose — two orders of magnitude over what the machine does — because this
tranche exists to catch a change that costs a hundredfold, not to police a millisecond. A tight
ceiling on a shared Windows host is a flaky test pretending to be a standard.
"""

import os
import sys
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import sats_core as C  # noqa: E402
import bench_timing as B  # noqa: E402


class DefaultBenchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = B.bench(n=5)

    def test_every_default_operation_is_measured_with_a_ceiling(self):
        self.assertGreaterEqual(len(self.report["results"]), 3)
        for name, row in self.report["results"].items():
            self.assertIn("median_ms", row, name)
            self.assertIn("p95_ms", row, name)
            self.assertIn("ceiling_ms", row, name)
            self.assertIn("over_ceiling", row, name)
            self.assertEqual(row["n"], 5, name)
            self.assertGreater(row["median_ms"], 0.0, name)

    def test_every_default_operation_is_under_its_ceiling(self):
        over = {name: row for name, row in self.report["results"].items() if row["over_ceiling"]}
        self.assertEqual(over, {}, f"over ceiling on this host: {over}")

    def test_the_handshake_is_actually_measured(self):
        self.assertIn("handshake", self.report["results"])
        self.assertIn("envelope_encode", self.report["results"])

    def test_p95_is_not_below_the_median(self):
        for name, row in self.report["results"].items():
            self.assertGreaterEqual(row["p95_ms"], row["median_ms"], name)

    def test_the_report_is_stable_in_shape_between_runs(self):
        again = B.bench(n=2)
        self.assertEqual(sorted(again["results"]), sorted(self.report["results"]))
        self.assertIn("ok", again)


class TeethTests(unittest.TestCase):
    def test_a_slow_operation_is_reported_over_its_ceiling(self):
        """The negative control: 50 ms against a 10 ms ceiling must be caught, not smoothed over."""
        slow = {"deliberately_slow": (lambda: time.sleep(0.05), 10.0)}
        report = B.bench(ops=slow, n=3)
        row = report["results"]["deliberately_slow"]
        self.assertGreater(row["median_ms"], 40.0, row)
        self.assertTrue(row["over_ceiling"], row)
        self.assertFalse(report["ok"], "a report with an over-ceiling operation must not be ok")

    def test_a_fast_operation_stays_under_its_ceiling(self):
        fast = {"trivial": (lambda: sum(range(1000)), 100.0)}
        report = B.bench(ops=fast, n=3)
        self.assertFalse(report["results"]["trivial"]["over_ceiling"])
        self.assertTrue(report["ok"])

    def test_an_operation_that_raises_is_reported_not_crashed(self):
        broken = {"boom": (lambda: (_ for _ in ()).throw(RuntimeError("nope")), 10.0)}
        report = B.bench(ops=broken, n=2)
        row = report["results"]["boom"]
        self.assertIn("error", row)
        self.assertFalse(report["ok"])

    def test_the_default_operations_are_real_code(self):
        """A bench of lambdas that return constants measures the harness, not the codec."""
        names = {name for name, _op in B.BENCH_OPS.items()}
        self.assertIn("handshake", names)
        for name, (op, ceiling) in B.BENCH_OPS.items():
            self.assertGreater(ceiling, 0.0, name)
            self.assertTrue(callable(op), name)
        _state, blob = C.client_hello(["sats/1"])
        self.assertTrue(blob.startswith(b"SATS-CH|"))


if __name__ == "__main__":
    unittest.main()
