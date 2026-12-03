"""The wiring gate: the lane's two policy modules, tied to the code that actually puts bytes on the wire.

`test_suite_floor.py` and `test_byte_budget.py` came from a single-docstring contract and were written by
the .239 lane, not by the author of `sats_core`. They pass on their own terms. That is exactly the
arrangement that produces a module nobody calls, so this file is the missing half: parity against
`sats_core`, proved on real handshake bytes rather than on a second copy of the same arithmetic.

It also records the two gaps as tests, in the form that cannot rot: a test that passes today *because*
the estate lacks the cap, and fails the day someone adds one.
"""

from __future__ import annotations

import unittest

import byte_budget as B
import sats_core as S
import suite_floor as F


class SuiteVectorParityTests(unittest.TestCase):
    """`byte_budget.encoded_suites` must be the bytes `client_hello` writes, not merely similar bytes."""

    CASES = (
        ["sats/1"],
        ["sats/0", "sats/1"],
        ["sats/1\u20ac", "sats/0"],          # non-ASCII: 3 UTF-8 bytes for the euro sign
        ["a" * 300],
    )

    def test_the_vector_is_exactly_the_hello_prefix(self):
        for suites in self.CASES:
            with self.subTest(suites=suites[:2]):
                _, blob = S.client_hello(list(suites))
                self.assertTrue(blob.startswith(b"SATS-CH|"))
                want = b"SATS-CH|" + B.encoded_suites(suites)
                self.assertEqual(blob[:len(want)], want,
                                 "byte_budget and sats_core disagree about the suite vector")

    def test_the_count_of_bytes_matches_what_a_reader_would_consume(self):
        for suites in self.CASES:
            with self.subTest(suites=suites[:2]):
                vec = B.encoded_suites(suites)
                n = int.from_bytes(vec[:4], "big")
                self.assertEqual(n, len(vec) - 4)
                self.assertEqual(S._read_u32(vec, 0, "suites length"), n)


class SuiteFloorParityTests(unittest.TestCase):
    """With no floor, the policy module must be indistinguishable from the handshake's own selection."""

    PAIRS = (
        (["sats/1"], ["sats/1"]),
        (["sats/0", "sats/1"], ["sats/1", "sats/0"]),
        (["sats/1", "sats/0"], ["sats/0"]),
        (["sats/0"], ["sats/1"]),
        ([], ["sats/1"]),
        (["sats/9"], ["sats/9"]),
    )

    def test_no_floor_agrees_with_select_suite_everywhere(self):
        for client, server in self.PAIRS:
            with self.subTest(client=client, server=server):
                try:
                    want = S.select_suite(list(client), list(server))
                except S.DowngradeError:
                    with self.assertRaises(F.NoCommonSuite):
                        F.select_with_floor(list(client), list(server))
                else:
                    self.assertEqual(F.select_with_floor(list(client), list(server)), want)

    def test_the_default_selector_and_the_handshake_pick_the_same_suite(self):
        """Same answer, not the same code path: proved by the handshake's own confirm accepting."""
        for client, server in ((["sats/1"], ["sats/1"]), (["sats/0", "sats/1"], ["sats/1", "sats/0"])):
            with self.subTest(client=client):
                chosen = F.select_with_floor(client, server)
                self.assertEqual(chosen, S.select_suite(client, server))
                _, sh = S.server_hello(S.client_hello(client)[1], server)
                self.assertIn(chosen.encode(), sh)


class GapTests(unittest.TestCase):
    """What the estate does *not* enforce, written so it cannot quietly become "done"."""

    # 32 suites is the documented count cap (sats_core.MAX_SUITES); these names are ~60 KB each, so the
    # vector is ~1.9 MB while the count is legal. That is the whole point: the cap counts entries.
    WIDE = ["sats/0:" + "x" * 60000] * 32

    def test_a_two_megabyte_suite_vector_is_accepted_today(self):
        """Passes only while there is no byte cap on the hello. When this fails, add the cap and fix the row."""
        self.assertEqual(len(self.WIDE), S.MAX_SUITES)
        vector_len = int.from_bytes(B.encoded_suites(self.WIDE)[:4], "big")
        self.assertGreater(vector_len, 1_500_000)
        _, blob = S.client_hello(self.WIDE)
        state, sh = S.server_hello(blob, ["sats/0:" + "x" * 60000])
        self.assertTrue(sh, "the handshake should complete: the estate has no byte budget on the hello")

    def test_the_count_cap_does_not_bound_the_size(self):
        """Two vectors, both legal by count, differ by three orders of magnitude in bytes."""
        small = B.encoded_suites(["sats/0"] * 2)
        wide = B.encoded_suites(self.WIDE)
        self.assertLessEqual(2, S.MAX_SUITES)
        self.assertGreater(len(wide), len(small) * 1000)

    def test_the_budget_would_have_refused_that_hello(self):
        with self.assertRaises(B.LengthBudgetError):
            B.enforce(self.WIDE, max_bytes=65536)

    def test_a_legacy_only_client_completes_against_a_server_that_serves_both(self):
        """The floor is not wired into the handshake: this passes, and that is the recorded residual."""
        _, blob = S.client_hello(["sats/0"])
        state, sh = S.server_hello(blob, ["sats/1", "sats/0"])
        self.assertTrue(sh)

    def test_the_floor_would_have_refused_that_client(self):
        with self.assertRaises(F.FloorError):
            F.select_with_floor(["sats/0"], ["sats/1", "sats/0"], floor="sats/1")


if __name__ == "__main__":
    unittest.main()
