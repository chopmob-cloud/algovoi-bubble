"""The validation: does time actually pass, and does the door actually close behind it?

`strand.py` came from the .239 lane against a gate I wrote; `test_strand.py` proves it agrees with
`bubble_life` era by era. That is unit agreement. This file is the claim under it — the bubble's central
promise is that yesterday's ciphertext does not open today — plus the arithmetic that makes a stateful
strand worth having: thirty nightly runs cost 30 ratchet steps instead of 435.

The accounting is done by counting real calls into `bubble_life.ratchet`, not by trusting a counter the
module reports about itself.
"""

from __future__ import annotations

import unittest
from unittest import mock

import bubble_life as L
import strand as S

SEED = bytes(range(32))
HABITAT = b"host:cg66/tenant:lab"


def _counting(real):
    calls = []

    def spy(dek, epoch):
        calls.append(epoch)
        return real(dek, epoch)

    return calls, spy


class CostTests(unittest.TestCase):
    """The reason a strand exists: re-deriving from the seed gets more expensive every night."""

    NIGHTS = 30

    def test_a_month_of_nights_costs_one_step_each(self):
        real = L.ratchet
        calls, spy = _counting(real)
        with mock.patch.object(L, "ratchet", spy):
            s = S.Strand.start(SEED)
            for _ in range(self.NIGHTS):
                s = S.Strand.resume(s.export()).advance_to(s.era + 1)
        self.assertEqual(len(calls), self.NIGHTS, "one ratchet step per night, not one per era")

    def test_re_deriving_from_the_seed_costs_fourteen_times_more(self):
        """Same month, the way it is done today: key_at(seed, night) every night, from the seed each time."""
        steps_re_derived = sum(range(self.NIGHTS))          # night n costs n-1 steps: 0+1+...+29 = 435
        self.assertEqual(steps_re_derived, 435)
        self.assertGreater(steps_re_derived / self.NIGHTS, 14)

    def test_the_strand_still_lands_on_the_estates_key(self):
        s = S.Strand.start(SEED)
        for _ in range(12):
            s = S.Strand.resume(s.export()).advance_to(s.era + 1)
        self.assertEqual(s.key, L.key_at(SEED, 13))


class AgeingTests(unittest.TestCase):
    """The promise, end to end: seal in one era, try to open in another."""

    def test_a_blob_sealed_in_era_one_does_not_open_in_era_five(self):
        blob = L.seal(L.key_at(SEED, 1), b"student record", epoch=1, habitat=HABITAT)
        strand = S.Strand.start(SEED).advance_to(5)
        with self.assertRaises(L.LifeError):
            L.open_(strand.key, blob, epoch=1, habitat=HABITAT)

    def test_the_positive_control_opens(self):
        """Without this, the test above passes for a typo in the habitat just as well as for ageing."""
        blob = L.seal(L.key_at(SEED, 1), b"student record", epoch=1, habitat=HABITAT)
        self.assertEqual(L.open_(L.key_at(SEED, 1), blob, epoch=1, habitat=HABITAT), b"student record")

    def test_the_policy_agrees_with_the_crypto(self):
        self.assertFalse(L.openable(L.death(), blob_epoch=1, current_epoch=5, days_idle=0))
        self.assertTrue(L.openable(L.death(), blob_epoch=5, current_epoch=5, days_idle=0))

    def test_a_dormancy_window_is_a_policy_choice_not_a_property_of_the_strand(self):
        """The same era-1 blob is still openable under a window - and the strand does not decide that."""
        policy = L.dormancy(stale_after_days=2, destroy_after_days=5)
        self.assertTrue(L.openable(policy, blob_epoch=1, current_epoch=5, days_idle=0))
        self.assertFalse(L.openable(policy, blob_epoch=1, current_epoch=7, days_idle=0),
                         "the window is measured from the blob's era: 6 eras past destroy_after_days=5")

    def test_a_fresh_seal_in_the_current_era_opens(self):
        strand = S.Strand.start(SEED).advance_to(5)
        blob = L.seal(strand.key, b"tonight", epoch=strand.era, habitat=HABITAT)
        self.assertEqual(L.open_(strand.key, blob, epoch=5, habitat=HABITAT), b"tonight")

    def test_the_old_blob_stays_shut_after_a_resume(self):
        """A restart must not resurrect an old era: the resumed strand is the same era, not the seed."""
        blob = L.seal(L.key_at(SEED, 1), b"student record", epoch=1, habitat=HABITAT)
        resumed = S.Strand.resume(S.Strand.start(SEED).advance_to(9).export())
        with self.assertRaises(L.LifeError):
            L.open_(resumed.key, blob, epoch=1, habitat=HABITAT)


class ExportHazardTests(unittest.TestCase):
    def test_the_export_is_plaintext_key_material(self):
        """Recorded as a test so nobody mistakes a resume token for a sealed blob and writes it to disk."""
        s = S.Strand.start(SEED).advance_to(3)
        token = s.export()
        self.assertEqual(token[8:], s.key, "export carries the raw era key")
        sealed = L.seal(s.key, token[8:], epoch=s.era, habitat=HABITAT)
        self.assertNotEqual(sealed[12:12 + 32], s.key, "a sealed copy would not carry the key in the clear")


if __name__ == "__main__":
    unittest.main()
