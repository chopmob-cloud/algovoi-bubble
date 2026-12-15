# SPDX-License-Identifier: Apache-2.0
"""test_suite_registry.py — executable checks for charter v0.2 P3."""

import unittest

import suite_registry as SR


class NegotiationControls(unittest.TestCase):
    def setUp(self):
        self.reg = SR.Registry()
        self.reg.register(SR.Suite("suite-a", window=(1, 3)))
        self.reg.register(SR.Suite("suite-b", window=(4, 6)))

    def test_era_negotiates_the_covering_suite(self):
        self.assertEqual(self.reg.negotiate(2).suite_id, "suite-a")
        self.assertEqual(self.reg.negotiate(5).suite_id, "suite-b")

    def test_an_era_with_no_window_is_refused(self):
        with self.assertRaises(SR.NoSuiteForEra):
            self.reg.negotiate(99)

    def test_unknown_suite_is_refused(self):
        with self.assertRaises(SR.UnknownSuite):
            self.reg.get("suite-z")


class ShredIsPermanentControls(unittest.TestCase):
    def setUp(self):
        self.reg = SR.Registry()
        self.reg.register(SR.Suite("suite-a", window=(1, 3)))

    def test_a_shredded_suite_cannot_be_adopted_again(self):
        self.reg.shred("suite-a")
        with self.assertRaises(SR.ResurrectionRefused):
            self.reg.adopt("suite-a", 2)

    def test_a_shredded_suite_is_never_negotiated(self):
        self.reg.shred("suite-a")
        with self.assertRaises(SR.NoSuiteForEra):
            self.reg.negotiate(2)

    def test_a_newer_suite_can_be_adopted_at_a_later_era(self):
        self.reg.register(SR.Suite("suite-c", window=(4, 6)))
        self.reg.adopt("suite-c", 4)
        self.assertEqual(self.reg.negotiate(4).suite_id, "suite-c")

    def test_adopting_a_suite_outside_its_window_is_refused(self):
        self.reg.register(SR.Suite("suite-c", window=(4, 6)))
        with self.assertRaises(ValueError):
            self.reg.adopt("suite-c", 2)


class RatchetCostIsMeasuredControls(unittest.TestCase):
    def test_cost_is_measured_not_assumed(self):
        suite = SR.Suite("suite-a", step_cost_s=0.001)
        out = SR.measure_ratchet_cost(suite, range(50), budget_s=15.0)
        self.assertTrue(out["measured"])
        self.assertEqual(out["steps"], 50)
        self.assertGreater(out["elapsed_s"], 0.0)  # actually timed
        self.assertLessEqual(out["elapsed_s"], 15.0)

    def test_a_budget_exceeded_by_measurement_raises(self):
        suite = SR.Suite("suite-a", step_cost_s=0.05)
        with self.assertRaises(SR.CostBudgetExceeded):
            SR.measure_ratchet_cost(suite, range(10), budget_s=0.05)

    def test_the_walk_returns_one_step_per_era(self):
        suite = SR.Suite("suite-a")
        steps = SR.walk_ratchet(suite, range(1, 4))
        self.assertEqual([s["era"] for s in steps], [1, 2, 3])


if __name__ == "__main__":
    unittest.main(verbosity=2)
