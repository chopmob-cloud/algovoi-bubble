"""Gate for the use-case catalogue: where the bubble is worth the cost, and where it is not.

A catalogue of uses is only useful if it is falsifiable, so the gate checks the things a sales deck
does not:

- every case names the **gap in the standard model** it exploits — a use case with no gap is a use case
  that should just use ordinary encryption;
- every case records its own **failure mode**, because every one of these has one;
- every control module cited exists on disk, and every asset it protects is a known asset from the
  threat model — the catalogue cannot invent assets to look broader;
- the language rule holds: nothing here is unbreakable, quantum-proof or squashed.
"""

from __future__ import annotations

import os
import unittest

import threat_model as T
import usecases as U


def _root() -> str:
    probe = os.getcwd()
    for _ in range(5):
        if os.path.exists(os.path.join(probe, "shard_seal.py")):
            return probe
        cand = os.path.join(probe, "sats")
        if os.path.exists(os.path.join(cand, "shard_seal.py")):
            return cand
        probe = os.path.dirname(probe)
    return os.getcwd()


ROOT = os.environ.get("SATS_ROOT") or _root()
BANNED = ("unbreakable", "quantum-proof", "quantum proof", "cannot be broken", "impossible to crack")


class ShapeTests(unittest.TestCase):
    def test_ids_are_unique(self) -> None:
        ids = [c.id for c in U.CASES]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_field_is_populated(self) -> None:
        for c in U.CASES:
            for f in ("id", "name", "sector", "actor", "asset", "standard_model_gap",
                      "prerequisites", "failure_mode", "effort", "status"):
                self.assertTrue(getattr(c, f, None), f"{c.id}: {f} is empty")
            self.assertTrue(c.control_modules, f"{c.id}: cites no control module")

    def test_vocabulary_is_constrained(self) -> None:
        for c in U.CASES:
            self.assertIn(c.effort, {"days", "weeks", "months"}, c.id)
            self.assertIn(c.status, {"ready", "partial", "research"}, c.id)
            self.assertIn(c.sector, U.SECTORS, c.id)

    def test_no_forbidden_language(self) -> None:
        for c in U.CASES:
            text = " ".join([c.name, c.standard_model_gap, c.failure_mode]).lower()
            for word in BANNED:
                self.assertNotIn(word, text, f"{c.id} uses banned language: {word}")


class CrossCheckTests(unittest.TestCase):
    def test_every_asset_is_a_known_asset(self) -> None:
        for c in U.CASES:
            self.assertIn(c.asset, T.ASSETS, f"{c.id}: unknown asset {c.asset}")

    def test_every_control_module_exists(self) -> None:
        missing = [f"{c.id}:{m}" for c in U.CASES for m in c.control_modules
                   if not os.path.exists(os.path.join(ROOT, m))]
        self.assertEqual(missing, [], f"modules that do not exist: {missing}")

    def test_every_sector_has_a_case(self) -> None:
        covered = {c.sector for c in U.CASES}
        self.assertEqual(sorted(U.SECTORS - covered), [], "sectors with no use case")

    def test_the_catalogue_has_breadth(self) -> None:
        self.assertGreaterEqual(len(U.CASES), 12)

    def test_coverage_is_complete(self) -> None:
        for sector, pct in U.coverage()["sectors"].items():
            self.assertEqual(pct, 100, sector)

    def test_ready_cases_are_a_small_honest_set(self) -> None:
        ready = U.ready()
        self.assertLessEqual(len(ready), 5, "a review that calls everything ready is not a review")
        self.assertTrue(ready, "at least one case should be buildable now")
