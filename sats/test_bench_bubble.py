"""Gate for the benchmark harness: numbers we can quote without lying about them.

A benchmark is a claim, so it needs the same treatment as any other claim: a fixed schema, properties
that must hold regardless of the machine, and no absolute throughput threshold (which would fail on a
busy host and teach us to ignore the suite).

What is asserted instead:
- the report has every field and nothing is `None` where a number is promised;
- the arithmetic is coherent: seal+open round-trips, AEAD overhead is the documented 28 bytes, a
  header is under 512 bytes, and the ratchet scales linearly in the number of steps;
- the run is bounded, so the suite cannot hang on someone's slow disk.

The linear-scaling requirement is not ours: `jobs/campaign/bench-bubble.md` line 31 states "the ratchet
must show linear scaling: 4x the steps costs roughly 4x, and the harness must not fake it by caching",
and line 6 defines `ratchet_cost(steps)` as the seconds to derive era `steps` from a fresh seed. Both
are asserted here, one by measurement and one by counting the work, because a timing ratio alone can
be argued away as machine noise while a call count cannot.
"""

from __future__ import annotations

import unittest
from unittest import mock

import bench_bubble as B
import bubble_life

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

        The ratio is asserted inside the band the job spec requires, not merely reported. The band is
        wide enough to survive a busy host and narrow enough to reject quadratic work: 4x the depth
        costs 4x when linear and 16x when every era is re-derived from the seed. The superlinearity
        previously observed here was structural, not machine noise: `ratchet_cost` derived every era
        1..n, so it performed n(n-1)/2 ratchet steps instead of n-1.

        Each depth is timed as the median of five blocks. A single sub-millisecond sample let
        one scheduling hiccup report 6.99 against this band on a gate run; the band itself is
        unchanged, and `RatchetInstrumentTests` proves the median still rejects quadratic work.
        """
        single = B.ratchet_cost_median(200)
        quad = B.ratchet_cost_median(800)
        self.assertGreater(quad, single, "more steps must cost more")
        self.assertLess(quad, 15.0, f"deriving 800 eras took {quad:.1f}s, which is not usable")
        ratio = quad / single
        lo, hi = B.LINEAR_BAND
        self.assertGreater(ratio, lo, f"ratio {ratio:.2f} suggests the work was skipped")
        self.assertLess(ratio, hi, f"ratio {ratio:.2f} is not the linear scaling the spec requires")

    def test_ratchet_cost_derives_only_the_era_it_was_asked_for(self) -> None:
        """The work count, which no amount of machine noise can explain away.

        `key_at(seed, n)` walks n-1 ratchet steps. Deriving every era 1..n instead performs
        n(n-1)/2 of them, which is the quadratic signature the timing ratio only hints at.
        """
        for n in (200, 800):
            with mock.patch.object(bubble_life, "ratchet", wraps=bubble_life.ratchet) as spy:
                B.ratchet_cost(n)
            self.assertEqual(spy.call_count, n - 1,
                             f"ratchet_cost({n}) performed {spy.call_count} ratchet steps, "
                             f"expected {n - 1}; {n * (n - 1) // 2} would mean every era was re-derived")

    def test_seal_and_open_round_trip(self) -> None:
        """The module docstring lists this as asserted, so assert it explicitly.

        A positive `open_per_s` only proves `open_` did not raise on the harness's own blob. The
        round-trip property is stronger and different: the plaintext comes back byte-identical.
        """
        seed = b"\x11" * 32
        habitat = b"gate-round-trip"
        payload = b"the quick brown fox jumps over the lazy dog" * 64
        key = bubble_life.key_at(seed, 7)
        blob = bubble_life.seal(key, payload, epoch=7, habitat=habitat)
        self.assertEqual(bubble_life.open_(key, blob, epoch=7, habitat=habitat), payload)

    def test_the_ratchet_reports_per_step_cost(self) -> None:
        self.assertGreater(self.r["ratchet"]["per_step_us"], 0)

    def test_the_report_exposes_the_scaling_ratio(self) -> None:
        """If deep eras are expensive, the operator must be able to see it in the report."""
        self.assertGreater(self.r["ratchet"].get("scaling_ratio", 0), 0)

    def test_the_scaling_ratio_is_inside_the_band_the_suite_asserts(self) -> None:
        """The published number and the asserted property must be the same property."""
        lo, hi = B.LINEAR_BAND
        self.assertTrue(lo < self.r["ratchet"]["scaling_ratio"] < hi,
                        f"reported scaling_ratio {self.r['ratchet']['scaling_ratio']} "
                        f"is outside the asserted band {B.LINEAR_BAND}")

    def test_the_aead_throughput_is_averaged_over_more_than_one_seal(self) -> None:
        """A single cold 1 MiB seal is a latency sample, not a throughput figure.

        The 4 KiB rate loop implies more MB/s than one cold 1 MiB seal reports, which is backwards
        for a bulk metric and is the tell that n=1 was measuring first-touch cost.
        """
        self.assertGreater(self.r["samples"]["aead"], 1,
                           "aead_mb_per_s must be averaged over repeated seals")

    def test_the_run_is_bounded(self) -> None:
        self.assertTrue(self.r["bounded"], "the harness must declare its own time bound")

    def test_two_runs_agree_on_the_sizes(self) -> None:
        self.assertEqual(B.run()["sizes"], self.r["sizes"])


class RatchetInstrumentTests(unittest.TestCase):
    """The scaling ratio is a quotient of two sub-millisecond timings.

    `ratchet_cost(200)` is about 0.8 ms and `ratchet_cost(800)` about 3 ms on the gate
    container. One scheduling hiccup during either call moves the quotient a long way: a
    gate run measured 6.99 against the asserted upper bound of 6.5 while both full-suite
    runs in the same gate passed. The band is not widened to absorb that. The instrument is
    changed to the median of several blocks, the same fix already proven in `test_timing`,
    and these tests show the fixture is hostile enough to tell the two instruments apart.
    """

    @staticmethod
    def _fake(samples):
        calls = {200: 0, 800: 0}

        def cost(steps):
            i = calls[steps]
            calls[steps] += 1
            return samples[steps][i]
        return cost

    def test_one_scheduling_hiccup_does_not_move_the_scaling_ratio(self) -> None:
        lo, hi = B.LINEAR_BAND
        # First 800-step block spikes 8x; every other block is honest.
        samples = {200: [0.0008] * 5, 800: [0.0256] + [0.0032] * 4}
        single = samples[800][0] / samples[200][0]
        self.assertFalse(lo < single < hi,
                         f"the fixture must defeat a single sample: ratio {single:.2f}")
        with mock.patch.object(B, "ratchet_cost", side_effect=self._fake(samples)):
            ratio = B.ratchet_cost_median(800) / B.ratchet_cost_median(200)
        self.assertTrue(lo < ratio < hi,
                        f"median of blocks reports {ratio:.2f}, outside {B.LINEAR_BAND}; "
                        "one hiccup must not decide the result")

    def test_the_median_instrument_still_rejects_quadratic_work(self) -> None:
        """A robust instrument must not become a permissive one."""
        lo, hi = B.LINEAR_BAND
        samples = {200: [0.0008] * 5, 800: [0.0128] * 5}   # 16x on every block
        with mock.patch.object(B, "ratchet_cost", side_effect=self._fake(samples)):
            ratio = B.ratchet_cost_median(800) / B.ratchet_cost_median(200)
        self.assertFalse(lo < ratio < hi,
                         f"genuine quadratic work reports {ratio:.2f} and must stay outside "
                         f"{B.LINEAR_BAND}")


from slow import mark_slow_module as _mark_slow

_mark_slow(globals())
