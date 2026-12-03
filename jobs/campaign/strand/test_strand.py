"""Gate for the stateful strand: the era it carries must be the estate's era, and it must cost one step.

The trap in a stateful ratchet is that it is easy to write a second derivation that agrees with the first
for a few eras and then quietly diverges. So the chain is compared to `bubble_life.key_at` at eras that
are not adjacent, the ratchet itself is spied on to prove `advance_to` does `n - era` steps rather than a
re-derivation, and the export format is fixed to the byte so a resumed strand cannot silently start
somewhere else.
"""

from __future__ import annotations

import struct
import unittest
from unittest import mock

import bubble_life as L
import strand as S

SEED = bytes(range(32))


class StartTests(unittest.TestCase):
    def test_start_is_era_one_and_its_key_is_the_seed(self):
        s = S.Strand.start(SEED)
        self.assertEqual(s.era, 1)
        self.assertEqual(s.key, SEED)

    def test_a_bad_seed_is_refused_by_the_estates_own_check(self):
        for bad in (b"short", bytes(31), "not bytes", bytes(33)):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(L.LifeError):
                    S.Strand.start(bad)


class ChainTests(unittest.TestCase):
    def test_the_key_agrees_with_key_at_at_non_adjacent_eras(self):
        for target in (2, 3, 17, 64):
            with self.subTest(target=target):
                self.assertEqual(S.Strand.start(SEED).advance_to(target).key, L.key_at(SEED, target))

    def test_advance_is_idempotent(self):
        s = S.Strand.start(SEED).advance_to(9)
        key, steps = s.key, s.steps_taken()
        s.advance_to(9)
        self.assertEqual((s.era, s.key, s.steps_taken()), (9, key, steps))

    def test_advancing_to_the_current_era_is_a_no_op(self):
        s = S.Strand.start(SEED)
        s.advance_to(1)
        self.assertEqual((s.era, s.key, s.steps_taken()), (1, SEED, 0))

    def test_going_backwards_is_refused(self):
        s = S.Strand.start(SEED).advance_to(5)
        with self.assertRaises(S.StrandError):
            s.advance_to(4)
        self.assertEqual(s.era, 5, "a refused rollback must not move the era")

    def test_zero_and_negative_targets_are_refused(self):
        for bad in (0, -1):
            with self.subTest(bad=bad):
                with self.assertRaises(S.StrandError):
                    S.Strand.start(SEED).advance_to(bad)

    def test_a_refused_rollback_leaves_the_key_alone(self):
        s = S.Strand.start(SEED).advance_to(3)
        key = s.key
        with self.assertRaises(S.StrandError):
            s.advance_to(2)
        self.assertEqual(s.key, key)


class StepAccountingTests(unittest.TestCase):
    def test_steps_taken_counts_eras_crossed_not_the_era_number(self):
        s = S.Strand.start(SEED).advance_to(10)
        self.assertEqual(s.steps_taken(), 9)

    def test_advance_to_calls_the_ratchet_once_per_era_crossed(self):
        real = L.ratchet
        calls = []

        def spy(dek, epoch):
            calls.append(epoch)
            return real(dek, epoch)

        with mock.patch.object(L, "ratchet", spy):
            S.Strand.start(SEED).advance_to(6)
        self.assertEqual(calls, [2, 3, 4, 5, 6], "advance_to must step, not re-derive")

    def test_a_long_jump_still_steps(self):
        real = L.ratchet
        calls = []
        with mock.patch.object(L, "ratchet", lambda d, e: (calls.append(e), real(d, e))[1]):
            S.Strand.start(SEED).advance_to(40)
        self.assertEqual(len(calls), 39)
        self.assertEqual(calls[0], 2)
        self.assertEqual(calls[-1], 40)


class ExportTests(unittest.TestCase):
    def test_the_export_is_era_then_key_in_40_bytes(self):
        s = S.Strand.start(SEED).advance_to(7)
        token = s.export()
        self.assertEqual(len(token), 40)
        self.assertEqual(struct.unpack(">Q", token[:8])[0], 7)
        self.assertEqual(token[8:], s.key)

    def test_resume_round_trips(self):
        s = S.Strand.start(SEED).advance_to(12)
        r = S.Strand.resume(s.export())
        self.assertEqual((r.era, r.key), (s.era, s.key))

    def test_a_resumed_strand_starts_its_step_count_at_zero(self):
        r = S.Strand.resume(S.Strand.start(SEED).advance_to(12).export())
        self.assertEqual(r.steps_taken(), 0, "a resumed strand inherits the era, not the history")

    def test_a_resumed_strand_continues_the_chain(self):
        r = S.Strand.resume(S.Strand.start(SEED).advance_to(5).export())
        self.assertEqual(r.advance_to(6).key, L.key_at(SEED, 6))

    def test_bad_tokens_are_refused(self):
        good = S.Strand.start(SEED).export()
        for bad in (good[:-1], good + b"\x00", b"", None, "not bytes"):
            with self.subTest(bad=type(bad).__name__):
                with self.assertRaises(S.StrandError):
                    S.Strand.resume(bad)

    def test_an_era_below_one_is_refused(self):
        with self.assertRaises(S.StrandError):
            S.Strand.resume(struct.pack(">Q", 0) + SEED)


if __name__ == "__main__":
    unittest.main()
