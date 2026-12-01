"""Gate for the cadence rule: "re-seal every few weeks, forever" made enforceable.

The strategic conclusion was that permanence is the vulnerability, so the re-seal interval is a
security parameter, not an operational preference. This module turns that into arithmetic a program
can refuse on:

    epoch_days = floor(horizon_days * (1 - margin))

- `horizon_days` is the assumed time for an adversary to gain the capability to break a sealed era;
- `margin` is the fraction of that horizon you refuse to use;
- a bubble older than `epoch_days` since its last re-seal is **stale** and must be refused, not warned.

The cadence carries the horizon and margin it was derived from, so a refusal can quote the exact
numbers it was based on ten years later, when nobody remembers the decision.
"""

from __future__ import annotations

import unittest

import cadence as C


class DerivationTests(unittest.TestCase):
    def test_epoch_length_is_the_horizon_less_the_margin(self) -> None:
        self.assertEqual(C.derive(horizon_days=1000, margin=0.5).epoch_days, 500)
        self.assertEqual(C.derive(horizon_days=3650, margin=0.98).epoch_days, 73)

    def test_a_tiny_horizon_still_yields_at_least_one_day(self) -> None:
        self.assertEqual(C.derive(horizon_days=1, margin=0.5).epoch_days, 1)

    def test_the_cadence_carries_its_own_reasoning(self) -> None:
        c = C.derive(horizon_days=1000, margin=0.5)
        self.assertEqual((c.horizon_days, c.margin), (1000, 0.5))

    def test_a_horizon_of_zero_is_refused(self) -> None:
        with self.assertRaises(C.CadenceError):
            C.derive(horizon_days=0)

    def test_a_margin_outside_the_interval_is_refused(self) -> None:
        for bad in (-0.1, 1.0, 1.5):
            with self.subTest(margin=bad), self.assertRaises(C.CadenceError):
                C.derive(horizon_days=100, margin=bad)

    def test_zero_margin_is_allowed_and_means_use_the_whole_horizon(self) -> None:
        self.assertEqual(C.derive(horizon_days=90, margin=0.0).epoch_days, 90)


class FreshnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.c = C.derive(horizon_days=100, margin=0.8)  # 20 days

    def test_a_bubble_sealed_today_is_not_due(self) -> None:
        self.assertFalse(C.due(last_refresh_day=1000, today=1000, cadence=self.c))

    def test_the_day_before_the_deadline_is_not_due(self) -> None:
        self.assertFalse(C.due(last_refresh_day=1000, today=1019, cadence=self.c))

    def test_the_deadline_itself_is_due(self) -> None:
        self.assertTrue(C.due(last_refresh_day=1000, today=1020, cadence=self.c))

    def test_overdue_counts_days_past_the_deadline(self) -> None:
        self.assertEqual(C.overdue(last_refresh_day=1000, today=1020, cadence=self.c), 0)
        self.assertEqual(C.overdue(last_refresh_day=1000, today=1025, cadence=self.c), 5)

    def test_refusal_happens_on_the_grace_after_the_deadline(self) -> None:
        C.refuse_if_stale(last_refresh_day=1000, today=1020, cadence=self.c)  # deadline day: allowed
        with self.assertRaises(C.CadenceError):
            C.refuse_if_stale(last_refresh_day=1000, today=1021, cadence=self.c)

    def test_the_refusal_quotes_its_numbers(self) -> None:
        with self.assertRaises(C.CadenceError) as ctx:
            C.refuse_if_stale(last_refresh_day=1000, today=1100, cadence=self.c)
        msg = str(ctx.exception)
        self.assertIn("20", msg, "the refusal must name the epoch length it enforced")
        self.assertIn("80", msg, "the refusal must name how far past the deadline the bubble is")

    def test_a_clock_that_goes_backwards_is_refused(self) -> None:
        with self.assertRaises(C.CadenceError):
            C.due(last_refresh_day=1000, today=999, cadence=self.c)

    def test_negatives_are_refused(self) -> None:
        with self.assertRaises(C.CadenceError):
            C.overdue(last_refresh_day=-1, today=10, cadence=self.c)

    def test_the_same_numbers_give_the_same_answer(self) -> None:
        self.assertEqual(C.overdue(last_refresh_day=0, today=77, cadence=self.c),
                         C.overdue(last_refresh_day=0, today=77, cadence=self.c))
