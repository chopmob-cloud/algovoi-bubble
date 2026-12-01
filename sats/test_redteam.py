"""T13 gate: the red-team harness must be able to fail.

Ten deterministic protocol attacks, all blocked, plus two positive controls: with a deliberately
weakened primitive the same harness must report a BREACH. A red-team run that cannot fail is a
press release, not a test.
"""
from __future__ import annotations

import importlib
import unittest

import sats_core as S
import sats_attacks as A

EXPECTED = {
    1: "transcript", 2: "replay", 3: "downgrade", 4: "aead", 5: "nonce",
    6: "length", 7: "confirm", 8: "signature", 9: "cross_session", 10: "field_substitution",
}


class RedTeamTests(unittest.TestCase):
    def test_ten_attacks_present(self) -> None:
        attacks = A.ATTACKS if hasattr(A, "ATTACKS") else None
        self.assertIsNotNone(attacks, "sats_attacks.py must expose ATTACKS")
        self.assertEqual(len(attacks), 10)
        names = {n for _, n, _ in attacks}
        self.assertEqual(names, set(EXPECTED.values()))

    def test_all_attacks_blocked(self) -> None:
        breaches = []
        for num, name, fn in A.ATTACKS:
            blocked, detail = fn()
            if not blocked:
                breaches.append(f"{num}:{name}:{detail}")
        self.assertEqual(breaches, [], f"attacks got through: {breaches}")

    @staticmethod
    def _by_name() -> dict:
        return {name: fn for _, name, fn in A.ATTACKS}

    def test_positive_control_aead(self) -> None:
        real = S.aead_decrypt
        S.aead_decrypt = lambda key, blob, aad: blob[12:-16]
        try:
            blocked, detail = self._by_name()["aead"]()
        finally:
            S.aead_decrypt = real
        self.assertFalse(blocked, "harness failed to see an unauthenticated AEAD")

    def test_positive_control_replay(self) -> None:
        class WeakWindow:
            def accept(self, seq):
                return True

        real = S.ReplayWindow
        S.ReplayWindow = WeakWindow
        try:
            blocked, detail = self._by_name()["replay"]()
        finally:
            S.ReplayWindow = real
        self.assertFalse(blocked, "harness failed to see a replay window that accepts twice")

    def test_exit_code_discipline(self) -> None:
        self.assertEqual(A.run(), 0, "run() must return 0 only when all ten are blocked")


if __name__ == "__main__":
    unittest.main(verbosity=2)
