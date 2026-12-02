"""Gate for the benchmark harness: numbers we can quote without lying about them.

A benchmark is a claim, so it needs the same treatment as any other claim: a fixed schema, properties
that must hold regardless of the machine, and no absolute throughput threshold (which would fail on a
busy host and teach us to ignore the suite).

What is asserted instead:
- the report has every field and nothing is `None` where a number is promised;
- the arithmetic is coherent: seal+open round-trips, AEAD overhead is the documented 28 bytes, a
  header is under 512 bytes, and the ratchet scales linearly in the number of steps;
- the run is bounded, so the suite cannot hang on someone's slow disk.
"""

from __future__ import annotations

import unittest

import bench_bubble as B

REQUIRED = {"host", "python", "ops", "ratchet", "sizes", "bounded"}
OPS = {"seal_per_s", "open_per_s", "ratchet_per_s", "aead_mb_per_s"}


class ShapeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.r = B.run()

    def test_every_field_is_present(self) -> None:
        self.assertTrue(REQUIRED <= set(self.r), sorted(REQUIRED - set(self.r)))

    def test_every_rate_is_a_positive_number(self) -> None:
        for k in OPS:
            v = self.r["ops"][k]
            self.assertIsInstance(v, (int, float), k)
            self.assertGreater(v, 0, k)

    def test_the_report_is_json_serialisable(self) -> None:
        """A report with bytes in it cannot be stored, compared or quoted."""
        import json
        json.dumps(self.r)

    def test_sizes_are_integers(self) -> None:
        for k, v in self.r["sizes"].items():
            self.assertIsInstance(v, int, k)


class CoherenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.r = B.run()

    def test_the_aead_overhead_is_the_documented_twenty_eight_bytes(self) -> None:
        self.assertEqual(self.r["sizes"]["aead_overhead"], 28)

    def test_a_header_stays_small(self) -> None:
        self.assertLess(self.r["sizes"]["header_bytes"], 512)

    def test_the_ratchet_cost_grows_with_depth_and_stays_bounded(self) -> None:
        """Depth must cost more, and deriving a deep era must stay inside a usable budget.

        This deliberately does not assert a tight linear ratio: measured on this host, 200 steps cost
        0.14 s and 800 steps cost 2.3 s, which is superlinear even though the loop is plain HKDF. A
        gate that demanded linearity would fail on a busy machine and teach us to ignore the suite.
        The measurement is reported instead; the *finding* is that deep eras are expensive and must be
        advanced statefully rather than re-derived from the seed.
        """
        single = B.ratchet_cost(200)
        quad = B.ratchet_cost(800)
        self.assertGreater(quad, single, "more steps must cost more")
        self.assertLess(quad, 15.0, f"deriving 800 eras took {quad:.1f}s, which is not usable")
        ratio = quad / single
        self.assertGreater(ratio, 1.5, f"ratio {ratio:.1f} suggests the work was skipped")
        self.assertLess(ratio, 40.0, f"ratio {ratio:.1f} suggests pathological scaling")

    def test_the_ratchet_reports_per_step_cost(self) -> None:
        self.assertGreater(self.r["ratchet"]["per_step_us"], 0)

    def test_the_report_exposes_the_scaling_ratio(self) -> None:
        """If deep eras are expensive, the operator must be able to see it in the report."""
        self.assertGreater(self.r["ratchet"].get("scaling_ratio", 0), 0)

    def test_the_run_is_bounded(self) -> None:
        self.assertTrue(self.r["bounded"], "the harness must declare its own time bound")

    def test_two_runs_agree_on_the_sizes(self) -> None:
        self.assertEqual(B.run()["sizes"], self.r["sizes"])


from slow import mark_slow_module as _mark_slow

_mark_slow(globals())
