# SPDX-License-Identifier: Apache-2.0
"""test_grace_bounds.py — mutation-pass gap closers for shred_intent.

Added after the mutation-testing pass found two genuine coverage gaps:
  M02  GRACE_DAYS_DEFAULT 7 -> 0   (default grace path never exercised)
  M03  MAX_GRACE_DAYS 365 -> 100000 (cap boundary never exercised)
These tests pin both so the mutants are killed. M04 (FAIL_VERDICT string
flip) is an equivalent mutant — the constant is used symmetrically by the
producer and the checker — and is documented, not force-killed.

Sandbox reference model only; no live wiring.
"""

import unittest

import shred_intent as SI
from test_shred_intent import _ev, _now, _signals, CREATED, PRIV


def _intent_default_grace(**over):
    """Intent signed WITHOUT an explicit grace_days, so the module default
    (GRACE_DAYS_DEFAULT) is what actually applies."""
    body = dict(intent_id="intent-001", era=3, ledger_id="ledger-A",
                signals=_signals("control-plane-verify-chain", "handover-chain"),
                created_at=CREATED)
    body.update(over)
    return SI.sign_intent(PRIV, **body)


class DefaultGraceWindow(unittest.TestCase):
    """Kills M02: the default grace window must be 7 days, not 0."""

    def test_omitting_grace_days_holds_the_window_open_on_day_six(self):
        d = _ev([_intent_default_grace()], [], set(), _now(6))
        self.assertEqual(d["action"], "REFUSE")
        self.assertIn("grace window", " ".join(d["reasons"]))

    def test_omitting_grace_days_executes_once_the_window_elapsed(self):
        d = _ev([_intent_default_grace()], [], set(), _now(8))
        self.assertEqual(d["action"], "EXECUTE")


class GraceCapBoundary(unittest.TestCase):
    """Kills M03: a grace window above MAX_GRACE_DAYS must hit the cap
    refusal branch, not slip through as a valid (misconfigured) window."""

    def test_grace_days_above_the_cap_is_refused_by_the_cap_branch(self):
        d = _ev([_intent_default_grace(grace_days=366)], [], set(), _now(8))
        self.assertEqual(d["action"], "REFUSE")
        reasons = " ".join(d["reasons"])
        # the cap branch fired (stable text), not the grace-window branch
        self.assertIn("grace_days must be an int", reasons)
        self.assertNotIn("grace window", reasons)

    def test_the_cap_value_is_the_charter_value_365(self):
        # pins the literal contract value; a raised cap would not contain it
        d = _ev([_intent_default_grace(grace_days=366)], [], set(), _now(8))
        self.assertIn("365", " ".join(d["reasons"]))


if __name__ == "__main__":
    unittest.main()
