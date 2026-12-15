# SPDX-License-Identifier: Apache-2.0
"""test_demo_mainnet_sweep.py — the demo's mainnet act and full-chain sweep.

The demo grew two acts beyond the four testnets:
  * mainnet alignment: the top-five DeFiLlama TVL chains, read from the
    shipped table (never re-typed), sealed through the same mechanism;
  * full sweep: every bound chain in the shipped table, one at a time.

These tests pin both acts to the shipped table and include can-fail
controls: if the mainnet act is fed two chains sharing one habitat, or the
sweep drops a bound chain, check_all() must go red. A demo that cannot
fail is not a proof.
"""

from __future__ import annotations

import contextlib
import io
import pathlib
import sys
import unittest

_HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE.parent / "src"))

import bubble_demo as D  # noqa: E402
import chain_context as CC  # noqa: E402


class MainnetActTests(unittest.TestCase):
    def test_mainnet_act_uses_the_shipped_table(self):
        mhab = D.mainnet_habitats()
        self.assertEqual(list(mhab), list(CC.TVL_TOP_50_KEYS[:5]),
                         "mainnet act must be the top-five TVL chains, in order")
        self.assertEqual(mhab, {n: CC.ALL_HABITATS[n] for n in mhab},
                         "mainnet habitats must equal the shipped table's")

    def test_sweep_covers_every_bound_chain(self):
        shab = D.sweep_habitats()
        self.assertEqual(set(shab), set(CC.ALL_HABITATS),
                         "sweep must cover every bound chain, no more, no fewer")
        self.assertEqual(len(shab), len(CC.ALL_HABITATS))

    def test_check_all_is_green(self):
        failed = [label for label, ok in D.check_all() if not ok]
        self.assertEqual(failed, [], f"demo checks failed: {failed}")

    def test_check_all_count_is_174(self):
        self.assertEqual(len(D.check_all()), 174,
                         "22 testnet + 32 mainnet + 120 sweep = 174")

    def test_demo_main_exits_zero(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = D.main()
        self.assertEqual(rc, 0)
        self.assertIn("RESULT: 174/174", buf.getvalue())

    def test_mainnet_can_fail(self):
        """Force two mainnet chains to share a habitat: check_all must go red."""
        original = D.mainnet_habitats

        def broken():
            h = original()
            names = list(h)
            h[names[1]] = h[names[0]]  # second mainnet chain: same habitat
            return h

        D.mainnet_habitats = broken
        try:
            failed = [label for label, ok in D.check_all() if not ok]
        finally:
            D.mainnet_habitats = original
        self.assertTrue(failed,
                        "check_all stayed green when two mainnet chains shared a habitat")

    def test_sweep_coverage_can_fail(self):
        """Drop one bound chain from the sweep: the coverage check must go red."""
        original = D.sweep_habitats

        def broken():
            h = original()
            h.pop(sorted(h)[-1])
            return h

        D.sweep_habitats = broken
        try:
            failed = [label for label, ok in D.check_all() if not ok]
        finally:
            D.sweep_habitats = original
        self.assertTrue(failed,
                        "check_all stayed green when the sweep dropped a bound chain")


if __name__ == "__main__":
    unittest.main()