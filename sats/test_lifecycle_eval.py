"""Gate for the independent life-cycle evaluator (8021's job).

The evaluator is the thing that decides between `death` and `dormancy`, so it must not take the
module's word for anything. It drives `bubble_life` as a black box and reports, per policy and per
scenario, whether the operator can still open the bubble and whether an attacker holding yesterday's
key can open today's blob.

Two controls make the evaluator itself trustworthy:

- a **broken ratchet** must be caught (a module whose `ratchet` returns its input unchanged is a box,
  not a bubble) — the evaluator has to report `attacker_can_open: True`;
- a **habitat-blind seal** must be caught (a module that never uses the habitat must be reported as
  `habitat_breach: True`).

An evaluator that passes both policies but fails to detect those fakes is worthless: it would bless a
rock.
"""

from __future__ import annotations

import unittest

import bubble_life as BL
import lifecycle_eval as EV

# --- the fakes ------------------------------------------------------------------------------------

class _NoRatchet:
    """Every epoch key is the same key: capture one epoch, own them all."""
    LifeError = BL.LifeError

    @staticmethod
    def key_at(seed, epoch):
        return seed

    @staticmethod
    def seal(key, plaintext, *, epoch, habitat):
        return key + plaintext  # not real crypto: enough to be openable, which is the point

    @staticmethod
    def open_(key, blob, *, epoch, habitat):
        if not blob.startswith(key):
            raise BL.LifeError("wrong key")
        return blob[len(key):]


class _HabitatBlind:
    """Real ratchet, but the habitat is never mixed in: copy the blob anywhere and it opens."""
    LifeError = BL.LifeError
    key_at = staticmethod(BL.key_at)
    ratchet = staticmethod(BL.ratchet)

    @staticmethod
    def seal(key, plaintext, *, epoch, habitat):
        return BL.seal(key, plaintext, epoch=epoch, habitat=b"ignored")

    @staticmethod
    def open_(key, blob, *, epoch, habitat):
        return BL.open_(key, blob, epoch=epoch, habitat=b"ignored")


DEATH = BL.death(stale_after_days=2)
DORM = BL.dormancy(stale_after_days=30, destroy_after_days=90)

SCENARIOS = [
    {"name": "fresh", "days_idle": 0},
    {"name": "one_week_neglected", "days_idle": 7},
    {"name": "one_month_neglected", "days_idle": 30},
    {"name": "quarter_neglected", "days_idle": 90},
    {"name": "quarter_plus_one", "days_idle": 91},
]


def by_name(rows, policy_name, scenario_name):
    for r in rows:
        if r["policy"] == policy_name and r["scenario"] == scenario_name:
            return r
    raise AssertionError(f"no row for {policy_name}/{scenario_name}: {[ (r['policy'], r['scenario']) for r in rows ]}")


class ShapeTests(unittest.TestCase):
    def test_every_policy_and_scenario_is_reported(self) -> None:
        rows = EV.evaluate(BL, [DEATH, DORM], SCENARIOS)
        self.assertEqual(len(rows), 2 * len(SCENARIOS))
        for r in rows:
            for field in ("policy", "scenario", "days_idle", "state", "operator_can_open",
                          "attacker_can_open", "habitat_breach"):
                self.assertIn(field, r)

    def test_the_state_matches_the_policy(self) -> None:
        rows = EV.evaluate(BL, [DEATH, DORM], SCENARIOS)
        self.assertEqual(by_name(rows, "death", "fresh")["state"], "alive")
        self.assertEqual(by_name(rows, "death", "one_week_neglected")["state"], "dead")
        self.assertEqual(by_name(rows, "dormancy", "one_week_neglected")["state"], "alive")
        self.assertEqual(by_name(rows, "dormancy", "one_month_neglected")["state"], "alive")
        self.assertEqual(by_name(rows, "dormancy", "quarter_plus_one")["state"], "dead")


class PolicyTests(unittest.TestCase):
    def test_death_loses_the_operator_within_a_week(self) -> None:
        rows = EV.evaluate(BL, [DEATH], SCENARIOS)
        self.assertTrue(by_name(rows, "death", "fresh")["operator_can_open"])
        self.assertFalse(by_name(rows, "death", "one_week_neglected")["operator_can_open"],
                         "the evaluator let a dead death-policy bubble be opened")

    def test_dormancy_carries_the_operator_to_the_window_edge(self) -> None:
        rows = EV.evaluate(BL, [DORM], SCENARIOS)
        self.assertTrue(by_name(rows, "dormancy", "quarter_neglected")["operator_can_open"])
        self.assertFalse(by_name(rows, "dormancy", "quarter_plus_one")["operator_can_open"])

    def test_a_healthy_module_leaks_nothing_to_yesterdays_key(self) -> None:
        rows = EV.evaluate(BL, [DEATH, DORM], SCENARIOS)
        self.assertFalse(any(r["attacker_can_open"] for r in rows),
                         "the evaluator reported a leak through a correct ratchet")
        self.assertFalse(any(r["habitat_breach"] for r in rows),
                         "the evaluator reported a habitat breach on a correct seal")

    def test_the_same_inputs_give_the_same_verdicts(self) -> None:
        self.assertEqual(EV.evaluate(BL, [DEATH, DORM], SCENARIOS),
                         EV.evaluate(BL, [DEATH, DORM], SCENARIOS))


class ControlTests(unittest.TestCase):
    def test_a_broken_ratchet_is_caught(self) -> None:
        rows = EV.evaluate(_NoRatchet, [DEATH], SCENARIOS)
        self.assertTrue(any(r["attacker_can_open"] for r in rows),
                        "an evaluator that cannot see a no-op ratchet would bless a rock")

    def test_a_habitat_blind_seal_is_caught(self) -> None:
        rows = EV.evaluate(_HabitatBlind, [DEATH], SCENARIOS)
        self.assertTrue(any(r["habitat_breach"] for r in rows),
                        "an evaluator blind to habitat binding cannot judge a bubble")

    def test_a_module_that_raises_is_inconclusive_not_a_pass(self) -> None:
        class Angry:
            LifeError = BL.LifeError

            @staticmethod
            def key_at(seed, epoch):
                raise RuntimeError("boom")

            @staticmethod
            def seal(key, plaintext, *, epoch, habitat):
                raise RuntimeError("boom")

            @staticmethod
            def open_(key, blob, *, epoch, habitat):
                raise RuntimeError("boom")

        rows = EV.evaluate(Angry, [DEATH], SCENARIOS)
        self.assertTrue(all(r["verdict"] == "INCONCLUSIVE" for r in rows),
                        "a crashing module was reported as a verdict")


if __name__ == "__main__":
    unittest.main(verbosity=2)
