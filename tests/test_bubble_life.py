# SPDX-License-Identifier: Apache-2.0
"""Gate for the bubble's lifecycle: does it age, live only in its habitat, and die honestly?

The estate today has no time axis beyond a 300-second device nonce and no habitat binding at all.
`shard_seal` carries no AAD, no epoch and no root, so a blob opens anywhere its passphrase and shares
go. This gate fixes the *mechanism* that makes a bubble a living thing rather than a signed rock:

1. **A ratchet.** The epoch key moves forward one way: a later epoch key cannot be walked
   backwards to recover an earlier key, so a compromised current key does not expose past
   blobs. An earlier key can derive later keys by ratcheting forward, so protect every epoch
   key as you would the seed.
2. **A habitat.** AAD binds the blob to `epoch` and a caller-supplied habitat string, so material
   copied out of its environment does not decrypt even with the right key.
3. **A policy.** Two candidate life cycles — `death` (no dormant tail) and `dormancy` (a bounded
   window in which a neglected bubble is recoverable by drill) — expressed as pure functions so a
   scenario matrix can be computed without a clock, a filesystem or a night's sleep.

Nothing here decides which policy wins. That is what `lifecycle_eval` measures.
"""

from __future__ import annotations

import os
import unittest

import bubble_life as BL

SEED = bytes(range(32))
OTHER = bytes(range(32, 64))
HABITAT = b"root:deadbeef|dev:a,dev:b|pack:2026-12-01"
ELSEWHERE = b"root:deadbeef|dev:c|pack:2026-12-01"


class RatchetTests(unittest.TestCase):
    def test_the_ratchet_is_deterministic(self) -> None:
        self.assertEqual(BL.ratchet(SEED, 2), BL.ratchet(SEED, 2))

    def test_every_epoch_key_is_distinct(self) -> None:
        keys = {BL.key_at(SEED, e) for e in range(1, 21)}
        self.assertEqual(len(keys), 20, "two epochs share a key — the ratchet is not separating them")

    def test_the_seed_is_the_first_epoch(self) -> None:
        self.assertEqual(BL.key_at(SEED, 1), SEED)

    def test_a_bytearray_seed_is_not_aliased_by_key_at(self) -> None:
        mutable = bytearray(SEED)
        k1 = BL.key_at(mutable, 1)
        self.assertIsInstance(k1, bytes)
        mutable[0] ^= 0xFF
        self.assertEqual(k1, SEED)
        self.assertEqual(BL.key_at(SEED, 1), SEED)

    def test_the_chain_composes(self) -> None:
        k3 = BL.ratchet(BL.ratchet(SEED, 2), 3)
        self.assertEqual(BL.key_at(SEED, 3), k3)

    def test_the_same_epoch_number_on_different_seeds_diverges(self) -> None:
        self.assertNotEqual(BL.key_at(SEED, 4), BL.key_at(OTHER, 4))

    def test_keys_are_thirty_two_bytes(self) -> None:
        self.assertEqual(len(BL.ratchet(SEED, 2)), 32)

    def test_a_seed_of_the_wrong_size_is_refused(self) -> None:
        with self.assertRaises(BL.LifeError):
            BL.ratchet(b"short", 2)

    def test_epoch_zero_is_not_a_valid_key_position(self) -> None:
        with self.assertRaises(BL.LifeError):
            BL.key_at(SEED, 0)


class HabitatTests(unittest.TestCase):
    def test_a_blob_opens_in_its_own_habitat(self) -> None:
        key = BL.key_at(SEED, 3)
        blob = BL.seal(key, b"the estate", epoch=3, habitat=HABITAT)
        self.assertEqual(BL.open_(key, blob, epoch=3, habitat=HABITAT), b"the estate")

    def test_the_same_key_elsewhere_does_not_open_it(self) -> None:
        key = BL.key_at(SEED, 3)
        blob = BL.seal(key, b"the estate", epoch=3, habitat=HABITAT)
        with self.assertRaises(BL.LifeError):
            BL.open_(key, blob, epoch=3, habitat=ELSEWHERE)

    def test_a_later_epoch_key_cannot_open_an_earlier_blob(self) -> None:
        key = BL.key_at(SEED, 3)
        blob = BL.seal(key, b"yesterday", epoch=3, habitat=HABITAT)
        with self.assertRaises(BL.LifeError):
            BL.open_(BL.key_at(SEED, 4), blob, epoch=3, habitat=HABITAT)

    def test_an_earlier_epoch_key_derives_later_epoch_keys_forward(self) -> None:
        """The forward ratchet is one-way backwards, not forwards: protect earlier keys."""
        k3 = BL.key_at(SEED, 3)
        k4 = BL.ratchet(k3, 4)
        self.assertEqual(k4, BL.key_at(SEED, 4))
        blob = BL.seal(k4, b"today", epoch=4, habitat=HABITAT)
        self.assertEqual(BL.open_(k4, blob, epoch=4, habitat=HABITAT), b"today")
        with self.assertRaises(BL.LifeError):
            BL.open_(k3, blob, epoch=4, habitat=HABITAT)

    def test_the_epoch_is_bound_into_the_aad(self) -> None:
        key = BL.key_at(SEED, 4)
        blob = BL.seal(key, b"today", epoch=4, habitat=HABITAT)
        with self.assertRaises(BL.LifeError):
            BL.open_(key, blob, epoch=5, habitat=HABITAT)

    def test_a_bytearray_habitat_is_accepted_as_bytes(self) -> None:
        key = BL.key_at(SEED, 2)
        blob = BL.seal(key, b"payload", epoch=2, habitat=bytearray(HABITAT))
        self.assertEqual(BL.open_(key, blob, epoch=2, habitat=HABITAT), b"payload")

    def test_invalid_epoch_values_raise_life_error(self) -> None:
        key = BL.key_at(SEED, 2)
        for epoch in (-1, 0, True, False, BL.MAX_EPOCH + 1, 1 << 64):
            with self.subTest(epoch=epoch):
                with self.assertRaises(BL.LifeError):
                    BL.seal(key, b"payload", epoch=epoch, habitat=HABITAT)

    def test_a_tampered_blob_is_refused(self) -> None:
        key = BL.key_at(SEED, 2)
        blob = bytearray(BL.seal(key, b"payload", epoch=2, habitat=HABITAT))
        blob[-1] ^= 0x01
        with self.assertRaises(BL.LifeError):
            BL.open_(key, bytes(blob), epoch=2, habitat=HABITAT)

    def test_two_seals_of_the_same_plaintext_differ(self) -> None:
        """A fresh nonce per seal. Deterministic nonces are only safe with one blob per (epoch, habitat),
        which is a footgun the moment a second pack is sealed in the same epoch."""
        key = BL.key_at(SEED, 2)
        a = BL.seal(key, b"same", epoch=2, habitat=HABITAT)
        b = BL.seal(key, b"same", epoch=2, habitat=HABITAT)
        self.assertNotEqual(a, b, "the same plaintext sealed twice produced identical bytes")

    def test_a_truncated_blob_is_refused_not_guessed(self) -> None:
        key = BL.key_at(SEED, 2)
        blob = BL.seal(key, b"payload", epoch=2, habitat=HABITAT)[:-4]
        with self.assertRaises(BL.LifeError):
            BL.open_(key, blob, epoch=2, habitat=HABITAT)


class PolicyTests(unittest.TestCase):
    def test_death_has_no_dormant_tail(self) -> None:
        p = BL.death(stale_after_days=2)
        self.assertEqual(BL.health(p, days_idle=0), "alive")
        self.assertEqual(BL.health(p, days_idle=2), "alive")
        self.assertEqual(BL.health(p, days_idle=3), "dead")

    def test_dormancy_walks_alive_starving_dead(self) -> None:
        p = BL.dormancy(stale_after_days=30, destroy_after_days=90)
        self.assertEqual(BL.health(p, days_idle=30), "alive")
        self.assertEqual(BL.health(p, days_idle=31), "starving")
        self.assertEqual(BL.health(p, days_idle=90), "starving")
        self.assertEqual(BL.health(p, days_idle=91), "dead")

    def test_dormancy_must_be_ordered(self) -> None:
        with self.assertRaises(BL.LifeError):
            BL.dormancy(stale_after_days=90, destroy_after_days=30)

    def test_direct_policy_construction_enforces_the_invariants(self) -> None:
        with self.assertRaises(BL.LifeError):
            BL.Policy(name="dormancy", stale_after_days=90, destroy_after_days=10, retains_past=True)
        with self.assertRaises(BL.LifeError):
            BL.Policy(name="bogus", stale_after_days=1)
        with self.assertRaises(BL.LifeError):
            BL.Policy(name="dormancy", stale_after_days=1, destroy_after_days=None, retains_past=True)
        with self.assertRaises(BL.LifeError):
            BL.Policy(name="death", stale_after_days=1, destroy_after_days=1, retains_past=True)
        self.assertEqual(BL.Policy(name="dormancy", stale_after_days=30, destroy_after_days=90).name,
                         "dormancy")

    def test_death_refuses_every_epoch_but_the_current_one(self) -> None:
        p = BL.death(stale_after_days=2)
        self.assertTrue(BL.openable(p, blob_epoch=5, current_epoch=5, days_idle=0))
        self.assertFalse(BL.openable(p, blob_epoch=4, current_epoch=5, days_idle=0))
        self.assertFalse(BL.openable(p, blob_epoch=6, current_epoch=5, days_idle=0))

    def test_dormancy_survives_neglect_within_the_window(self) -> None:
        p = BL.dormancy(stale_after_days=30, destroy_after_days=90)
        self.assertTrue(BL.openable(p, blob_epoch=5, current_epoch=5, days_idle=60),
                        "a neglected bubble died before its destroy window")

    def test_dormancy_retains_keys_for_exactly_its_window(self) -> None:
        """The window is measured in epochs as well as days: a nightly refresh makes them the same axis."""
        p = BL.dormancy(stale_after_days=30, destroy_after_days=90)
        self.assertTrue(BL.openable(p, blob_epoch=110, current_epoch=200, days_idle=0),
                        "an epoch at the window edge was refused")
        self.assertFalse(BL.openable(p, blob_epoch=109, current_epoch=200, days_idle=0),
                         "an epoch one past the window was still openable")
        self.assertFalse(BL.openable(p, blob_epoch=201, current_epoch=200, days_idle=0),
                         "a future blob epoch was accepted")

    def test_nothing_opens_once_dead(self) -> None:
        for p in (BL.death(stale_after_days=2), BL.dormancy(stale_after_days=30, destroy_after_days=90)):
            with self.subTest(policy=p.name):
                self.assertFalse(BL.openable(p, blob_epoch=5, current_epoch=5, days_idle=10_000))

    def test_a_clock_that_goes_backwards_is_refused(self) -> None:
        for p in (BL.death(stale_after_days=2), BL.dormancy(stale_after_days=30, destroy_after_days=90)):
            with self.subTest(policy=p.name):
                with self.assertRaises(BL.LifeError):
                    BL.health(p, days_idle=-1)

    def test_health_refuses_bool_days_idle(self) -> None:
        p = BL.death(stale_after_days=2)
        for bad in (True, False):
            with self.subTest(days_idle=bad):
                with self.assertRaises(BL.LifeError):
                    BL.health(p, days_idle=bad)

    def test_advance_moves_exactly_one_epoch(self) -> None:
        self.assertEqual(BL.advance(7), 8)
        self.assertEqual(BL.advance(BL.MAX_EPOCH - 1), BL.MAX_EPOCH)
        with self.assertRaises(BL.LifeError):
            BL.advance(0)
        with self.assertRaises(BL.LifeError):
            BL.advance(BL.MAX_EPOCH)

    def test_openable_refuses_epochs_outside_the_supported_range(self) -> None:
        p = BL.death(stale_after_days=2)
        for blob_epoch, current_epoch in ((0, 1), (1, 0), (-1, 1), (1, BL.MAX_EPOCH + 1),
                                          (BL.MAX_EPOCH + 1, BL.MAX_EPOCH + 1)):
            with self.subTest(blob_epoch=blob_epoch, current_epoch=current_epoch):
                with self.assertRaises(BL.LifeError):
                    BL.openable(p, blob_epoch=blob_epoch, current_epoch=current_epoch, days_idle=0)

    def test_the_policy_reports_its_own_name(self) -> None:
        self.assertEqual(BL.death().name, "death")
        self.assertEqual(BL.dormancy(stale_after_days=30, destroy_after_days=90).name, "dormancy")


class MatrixTests(unittest.TestCase):
    """The decision table, computed rather than argued. These rows are the whole point of the gate."""

    def test_the_timeline_matrix_is_as_specified(self) -> None:
        death = BL.death(stale_after_days=2)
        dorm = BL.dormancy(stale_after_days=30, destroy_after_days=90)
        expected = [
            # days_idle, death, dormancy
            (0, True, True),
            (2, True, True),
            (7, False, True),
            (30, False, True),
            (60, False, True),
            (90, False, True),
            (91, False, False),
            (365, False, False),
        ]
        for idle, death_ok, dorm_ok in expected:
            with self.subTest(days_idle=idle):
                self.assertEqual(BL.openable(death, blob_epoch=9, current_epoch=9, days_idle=idle), death_ok)
                self.assertEqual(BL.openable(dorm, blob_epoch=9, current_epoch=9, days_idle=idle), dorm_ok)

    def test_the_epoch_key_is_distinct_from_the_next_epoch_key(self) -> None:
        """With the AAD epoch held equal, only the matching epoch key opens its own blob."""
        old = BL.key_at(SEED, 1)
        blob = BL.seal(old, b"epoch one secret", epoch=1, habitat=HABITAT)
        new = BL.key_at(SEED, 2)
        with self.assertRaises(BL.LifeError):
            BL.open_(new, blob, epoch=1, habitat=HABITAT)
        self.assertEqual(BL.open_(old, blob, epoch=1, habitat=HABITAT), b"epoch one secret")


class BoundedRatchetTests(unittest.TestCase):
    def test_key_at_refuses_an_unbounded_epoch(self) -> None:
        original = BL.ratchet
        def forbidden(*_a, **_k):
            raise AssertionError("key_at started ratcheting past its bound")
        BL.ratchet = forbidden
        try:
            with self.assertRaises(BL.LifeError):
                BL.key_at(bytes(range(32)), BL.MAX_EPOCH + 1)
        finally:
            BL.ratchet = original

    def test_ratchet_refuses_an_unbounded_epoch(self) -> None:
        with self.assertRaises(BL.LifeError):
            BL.ratchet(bytes(range(32)), BL.MAX_EPOCH + 1)

    def test_the_maximum_epoch_is_accepted(self) -> None:
        key = BL.key_at(SEED, 2)
        blob = BL.seal(key, b"max epoch", epoch=BL.MAX_EPOCH, habitat=HABITAT)
        self.assertEqual(BL.open_(key, blob, epoch=BL.MAX_EPOCH, habitat=HABITAT), b"max epoch")
        self.assertEqual(len(BL.ratchet(SEED, BL.MAX_EPOCH)), 32)

    def test_key_at_accepts_the_maximum_epoch(self) -> None:
        original = BL.ratchet
        BL.ratchet = lambda key, epoch: key
        try:
            self.assertEqual(BL.key_at(SEED, BL.MAX_EPOCH), SEED)
        finally:
            BL.ratchet = original


if __name__ == "__main__":
    unittest.main(verbosity=2)
