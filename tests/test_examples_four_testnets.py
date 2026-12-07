"""test_examples_four_testnets.py — the four-testnet demo must refuse cross-chain opens.

This proves the demo's own checks can fail: if two chains are given the same
habitat, check_all() must report failures. A demo that cannot fail is not a
proof.
"""

from __future__ import annotations

import pathlib
import sys
import unittest

_HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent / "src"))
sys.path.insert(0, str(_HERE.parent / "examples"))

import four_testnet_demos as D  # noqa: E402


class FourTestnetDemoTests(unittest.TestCase):
    def test_every_expected_check_passes(self):
        results = D.check_all()
        self.assertTrue(results, "the demo produced no checks")
        failed = [label for label, ok in results if not ok]
        self.assertEqual(failed, [], f"demo checks failed: {failed}")

    def test_round_trip_returns_the_message(self):
        h = D.habitats()["sepolia"]
        nonce, ct = D.seal(h, D.MESSAGE)
        self.assertEqual(D.try_open(h, nonce, ct), D.MESSAGE)

    def test_wrong_chain_is_refused(self):
        hab = D.habitats()
        nonce, ct = D.seal(hab["sepolia"], D.MESSAGE)
        self.assertIsNone(D.try_open(hab["bitcoin-testnet3"], nonce, ct))

    def test_wrong_era_is_refused(self):
        h = D.habitats()["solana-devnet"]
        nonce, ct = D.seal(h, D.MESSAGE)
        self.assertIsNone(D.try_open(h, nonce, ct, era=D.ERA + 1))

    def test_four_chains_have_four_habitats_and_four_keys(self):
        hab = D.habitats()
        self.assertEqual(len(hab), 4)
        self.assertEqual(len(set(hab.values())), 4, "two chains share a habitat digest")
        self.assertEqual(len({D.key_for(h) for h in hab.values()}), 4,
                         "two chains share an era key")

    def test_check_all_can_fail(self):
        """Force two chains to share a habitat: check_all must go red."""
        original = D.habitats

        def broken():
            h = original()
            h["bitcoin-testnet3"] = h["sepolia"]
            return h

        D.habitats = broken
        try:
            results = D.check_all()
        finally:
            D.habitats = original
        failed = [label for label, ok in results if not ok]
        self.assertTrue(failed,
                        "check_all stayed green when two chains shared a habitat")


if __name__ == "__main__":
    unittest.main()
