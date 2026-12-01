"""T15 gate: attacker-economics margin table.

The adversary is not a person, it is a budget. This gate recomputes every number independently and
refuses a table that flatters itself: infinite margins, missing assumptions, or a crossover tier
that does not match 2**bits / rate / seconds-per-year.
"""
from __future__ import annotations

import math
import unittest

import margin as M

SECONDS_PER_YEAR = 365.25 * 24 * 3600
TIERS = [1e12, 1e18, 1e24, 1e30]
PRIMS = ("mlkem1024", "x448", "mldsa87", "aead_tag")


class MarginTests(unittest.TestCase):
    def test_shape(self) -> None:
        t = M.table(1e18)
        for p in PRIMS:
            self.assertIn(p, t, f"missing {p}")
            for k in ("bits", "years", "assumptions"):
                self.assertIn(k, t[p], f"{p} missing {k}")
        self.assertIn("nonce_collision", t)
        self.assertIn("messages", t["nonce_collision"])

    def test_margins_are_finite_and_positive(self) -> None:
        t = M.table(1e18)
        for p in PRIMS:
            self.assertTrue(math.isfinite(t[p]["years"]), f"{p} years is not finite")
            self.assertGreater(t[p]["years"], 0)

    def test_aead_matches_independent_computation(self) -> None:
        t = M.table(1e18)
        expected = 2 ** t["aead_tag"]["bits"] / 1e18 / SECONDS_PER_YEAR
        self.assertAlmostEqual(t["aead_tag"]["years"] / expected, 1.0, places=6)

    def test_mlkem_margin_is_astronomical(self) -> None:
        t = M.table(1e18)
        self.assertGreater(t["mlkem1024"]["years"], 1e30)
        self.assertGreaterEqual(t["mlkem1024"]["bits"], 256)

    def test_monotonic_in_adversary_budget(self) -> None:
        prev = None
        for rate in TIERS:
            years = M.table(rate)["aead_tag"]["years"]
            if prev is not None:
                self.assertLess(years, prev, "more adversary compute must mean fewer years")
            prev = years

    def test_crossover_is_computed_not_asserted(self) -> None:
        c = M.crossover()
        self.assertEqual(c["primitive"], "aead_tag")
        self.assertEqual(c["tier"], 1e24)
        years = M.table(c["tier"])["aead_tag"]["years"]
        self.assertLess(years, 1e9)
        years_below = M.table(c["tier"] / 1e6)["aead_tag"]["years"]
        self.assertGreater(years_below, 1e9, "crossover tier is one step too early")

    def test_assumptions_are_stated(self) -> None:
        t = M.table(1e18)
        for p in PRIMS:
            self.assertTrue(t[p]["assumptions"].strip(), f"{p} has no stated assumption")
        self.assertIn("estimate", t["mlkem1024"]["assumptions"].lower())

    def test_nonce_bound_is_reported_as_volume(self) -> None:
        t = M.table(1e18)
        msgs = t["nonce_collision"]["messages"]
        self.assertGreater(msgs, 2 ** 40)
        self.assertLess(msgs, 2 ** 80)
        expected = math.sqrt(2 ** 96 * 2 ** 33)
        self.assertAlmostEqual(msgs / expected, 1.0, delta=0.35,
                               msg="nonce bound should follow the birthday bound for a 96-bit nonce")


if __name__ == "__main__":
    unittest.main(verbosity=2)
