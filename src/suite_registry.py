# SPDX-License-Identifier: Apache-2.0
"""suite_registry.py — executable model of charter v0.2 P3 (crypto-agility).

P3 requires: an algorithm registry and suite negotiation per era; the
ratchet cost is MEASURED, not assumed (I6 budget: 15 s); and a newer
suite can be adopted at a later era WITHOUT resurrecting a shredded one.

Modelled here:
- Registry of algorithm suites, each with a status (active | shredded)
  and an eras-in-service mapping.
- negotiate(era) -> the suite whose service window covers that era;
  no window -> NoSuiteForEra.
- adopt(suite_id, era): a shredded suite can never be re-adopted
  (ResurrectionRefused); a newer suite can be adopted at a later era.
- measure_ratchet_cost(n, budget_s): times n ratchet steps and returns
  the measurement; raises CostBudgetExceeded when over budget. The
  number is measured at run time, never typed.

Sandbox reference model only; no live keys are handled here.
"""

from __future__ import annotations

import time


class UnknownSuite(Exception):
    """The requested suite is not in the registry."""


class ResurrectionRefused(Exception):
    """A shredded suite cannot be brought back into service."""


class NoSuiteForEra(Exception):
    """No suite's service window covers the requested era."""


class CostBudgetExceeded(Exception):
    """Measured ratchet cost exceeded its budget."""


class Suite:
    def __init__(self, suite_id: str, *, step_cost_s: float = 0.0,
                 window: tuple[int, int] | None = None):
        self.suite_id = suite_id
        self.status = "active"
        self.step_cost_s = step_cost_s
        self.window = window  # (first_era, last_era) inclusive

    def covers(self, era: int) -> bool:
        return self.window is not None and self.window[0] <= era <= self.window[1]


class Registry:
    def __init__(self):
        self._suites: dict[str, Suite] = {}

    def register(self, suite: Suite) -> None:
        self._suites[suite.suite_id] = suite

    def get(self, suite_id: str) -> Suite:
        if suite_id not in self._suites:
            raise UnknownSuite(f"suite {suite_id!r} is not registered")
        return self._suites[suite_id]

    def shred(self, suite_id: str) -> None:
        """Shredding is permanent: the suite leaves service forever."""
        self.get(suite_id).status = "shredded"

    def negotiate(self, era: int) -> Suite:
        """The active suite whose window covers this era."""
        for suite in self._suites.values():
            if suite.status == "active" and suite.covers(era):
                return suite
        raise NoSuiteForEra(f"no active suite covers era {era}")

    def adopt(self, suite_id: str, era: int) -> Suite:
        """Bring a suite into service at `era`.

        Refuses to resurrect a shredded suite; refuses to move a suite
        whose window does not cover `era`.
        """
        suite = self.get(suite_id)
        if suite.status == "shredded":
            raise ResurrectionRefused(
                f"suite {suite_id!r} was shredded and cannot be adopted")
        if not suite.covers(era):
            raise ValueError(
                f"suite {suite_id!r} window {suite.window} does not cover era {era}")
        suite.status = "active"
        return suite


def ratchet_step(suite: Suite, era: int) -> dict:
    """One ratchet step: costs the suite's declared per-step cost."""
    if suite.step_cost_s:
        time.sleep(suite.step_cost_s)
    return {"suite": suite.suite_id, "era": era}


def walk_ratchet(suite: Suite, eras: range) -> list[dict]:
    return [ratchet_step(suite, e) for e in eras]


def measure_ratchet_cost(suite: Suite, eras: range, *, budget_s: float) -> dict:
    """MEASURED cost: wall-clock around the walk, compared to budget."""
    t0 = time.monotonic()
    steps = walk_ratchet(suite, eras)
    elapsed = time.monotonic() - t0
    if elapsed > budget_s:
        raise CostBudgetExceeded(
            f"{len(steps)} ratchet steps took {elapsed:.3f}s > budget {budget_s}s")
    return {"steps": len(steps), "elapsed_s": round(elapsed, 6),
            "budget_s": budget_s, "measured": True}
