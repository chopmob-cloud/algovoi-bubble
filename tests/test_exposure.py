# SPDX-License-Identifier: Apache-2.0
"""Gate for the exposure report: what survives when the standard model breaks?

The bubble is a composition of standard primitives, so it inherits their break. The honest question
is not "does the bubble survive cryptography breaking" — it does not, for anything still sealed — but
"how much is lost, and what is lost permanently versus recoverable later".

The one durable protection is **destruction**: a key that no longer exists cannot be broken, no matter
what compute arrives. This report enumerates, for a given break, which eras are permanently safe and
which are exposed — and it surfaces the trap that makes most crypto-shredding claims false:

    if each pack carries its own wrapped era key, then breaking the KEM exposes every era ever
    written, including the ones the store "destroyed".

so the report must distinguish `wrap_in_pack` eras from store-only eras, and a destroyed era is only
permanently safe when its key had no copy inside the ciphertext.
"""

from __future__ import annotations

import unittest

import exposure as X


def era(n: int, day: int, *, destroyed: bool = False, wrap_in_pack: bool = False) -> X.Era:
    return X.Era(era=n, seal_day=day, destroyed=destroyed, wrap_in_pack=wrap_in_pack)


class BreakKindTests(unittest.TestCase):
    def test_an_unknown_break_kind_is_refused(self) -> None:
        with self.assertRaises(X.ExposureError):
            X.report([era(1, 10)], break_kind="vibes")

    def test_no_break_exposes_nothing(self) -> None:
        r = X.report([era(1, 10), era(2, 20, destroyed=True)], break_kind="none")
        self.assertEqual(r["exposed"], [])
        self.assertEqual(sorted(r["safe"]), [1, 2])


class AEADBreakTests(unittest.TestCase):
    def test_an_aead_break_does_not_expose_destroyed_eras(self) -> None:
        r = X.report([era(1, 10, destroyed=True), era(2, 20)], break_kind="aead")
        self.assertEqual(r["exposed"], [2])
        self.assertEqual(r["safe"], [1])

    def test_an_aead_break_does_not_expose_a_pack_wrapped_era_if_its_key_is_destroyed(self) -> None:
        """If the AEAD is broken but the era key is gone, the ciphertext is still junk."""
        r = X.report([era(1, 10, destroyed=True, wrap_in_pack=True)], break_kind="aead")
        self.assertEqual(r["safe"], [1])
        self.assertEqual(r["exposed"], [])


class KEMBreakTests(unittest.TestCase):
    def test_a_kem_break_exposes_every_live_era(self) -> None:
        r = X.report([era(1, 10), era(2, 20), era(3, 30)], break_kind="kem")
        self.assertEqual(r["exposed"], [1, 2, 3])
        self.assertEqual(r["safe"], [])

    def test_a_destroyed_era_is_safe_if_the_store_held_the_only_copy(self) -> None:
        r = X.report([era(1, 10, destroyed=True)], break_kind="kem")
        self.assertEqual(r["safe"], [1])
        self.assertEqual(r["exposed"], [])

    def test_a_destroyed_era_is_NOT_safe_if_the_pack_carried_a_wrap(self) -> None:
        """The trap: 'we destroyed the key' is false while a wrapped copy travels with the ciphertext."""
        r = X.report([era(1, 10, destroyed=True, wrap_in_pack=True)], break_kind="kem")
        self.assertEqual(r["exposed"], [1])
        self.assertEqual(r["safe"], [])

    def test_the_report_says_why_a_destroyed_era_is_still_exposed(self) -> None:
        r = X.report([era(1, 10, destroyed=True, wrap_in_pack=True)], break_kind="kem")
        self.assertIn("wrap", r["findings"][0].lower())


class TotalBreakTests(unittest.TestCase):
    def test_a_total_break_exposes_everything_not_truly_destroyed(self) -> None:
        r = X.report([era(1, 10, destroyed=True), era(2, 20, destroyed=True, wrap_in_pack=True),
                      era(3, 30)], break_kind="both")
        self.assertEqual(r["exposed"], [2, 3])
        self.assertEqual(r["safe"], [1])

    def test_the_boundary_day_is_the_last_permanently_safe_seal(self) -> None:
        r = X.report([era(1, 10, destroyed=True), era(2, 20, destroyed=True),
                      era(3, 30)], break_kind="both")
        self.assertEqual(r["safe_through_day"], 20)

    def test_no_safe_eras_means_no_boundary(self) -> None:
        r = X.report([era(3, 30)], break_kind="both")
        self.assertIsNone(r["safe_through_day"])

    def test_the_report_is_a_partition(self) -> None:
        eras = [era(1, 10, destroyed=True), era(2, 20), era(3, 30, destroyed=True, wrap_in_pack=True)]
        r = X.report(eras, break_kind="both")
        self.assertEqual(sorted(r["safe"] + r["exposed"]), [1, 2, 3])
        self.assertEqual(len(set(r["safe"]) & set(r["exposed"])), 0)

    def test_a_duplicate_era_is_refused(self) -> None:
        with self.assertRaises(X.ExposureError):
            X.report([era(1, 10), era(1, 20)], break_kind="both")

    def test_summary_counts_match(self) -> None:
        r = X.report([era(1, 10, destroyed=True), era(2, 20)], break_kind="both")
        self.assertEqual((r["summary"]["safe"], r["summary"]["exposed"]), (1, 1))


class TypeValidationTests(unittest.TestCase):
    def test_bool_is_not_an_era_or_day(self) -> None:
        with self.assertRaises(X.ExposureError):
            X.report([X.Era(True, 10)], break_kind="both")
        with self.assertRaises(X.ExposureError):
            X.report([X.Era(1, True)], break_kind="both")

    def test_non_bool_flags_are_refused(self) -> None:
        for bad in (1, 0, "yes"):
            with self.subTest(bad=bad):
                with self.assertRaises(X.ExposureError):
                    X.report([X.Era(1, 10, destroyed=bad)], break_kind="both")
                with self.assertRaises(X.ExposureError):
                    X.report([X.Era(1, 10, wrap_in_pack=bad)], break_kind="both")


if __name__ == "__main__":
    unittest.main()
