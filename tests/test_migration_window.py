# SPDX-License-Identifier: Apache-2.0
"""test_migration_window.py — executable checks for charter v0.2 P4."""

import unittest

import migration_window as MW


class DualAlgorithmControls(unittest.TestCase):
    def setUp(self):
        self.w = MW.MigrationWindow(old="ed25519", new="ml-dsa-44",
                                    conformance_ok=True)

    def test_during_the_window_either_algorithm_verifies(self):
        self.assertEqual(self.w.verify("ed25519"), "ed25519")
        self.assertEqual(self.w.verify("ml-dsa-44"), "ml-dsa-44")

    def test_an_unrelated_algorithm_is_not_in_the_window(self):
        with self.assertRaises(MW.WindowNotClosed):
            self.w.verify("rsa-2048")

    def test_a_window_between_identical_algorithms_is_refused(self):
        with self.assertRaises(ValueError):
            MW.MigrationWindow(old="ed25519", new="ed25519")


class DeprecationNeedsConformanceControls(unittest.TestCase):
    def setUp(self):
        self.w = MW.MigrationWindow(old="ed25519", new="ml-dsa-44",
                                    conformance_ok=True)

    def test_closing_without_conformance_is_refused(self):
        w = MW.MigrationWindow(old="ed25519", new="ml-dsa-44",
                               conformance_ok=False)
        with self.assertRaises(MW.ConformanceRequired):
            w.close(era=5)
        self.assertTrue(w.open)  # still open: no silent swap
        self.assertEqual(w.verify("ed25519"), "ed25519")

    def test_after_a_legal_close_the_old_algorithm_is_deprecated(self):
        self.w.close(era=5)
        self.assertEqual(self.w.verify("ml-dsa-44"), "ml-dsa-44")
        with self.assertRaises(MW.OldAlgorithmRefused):
            self.w.verify("ed25519")

    def test_the_close_records_the_era(self):
        self.w.close(era=7)
        self.assertEqual(self.w.state()["closed_at_era"], 7)
        self.assertFalse(self.w.state()["open"])


class NoSilentSwapsControls(unittest.TestCase):
    def test_verification_never_changes_state_silently(self):
        # verify() calls cannot migrate, deprecate or close anything:
        # the swap only happens through an explicit, conformance-gated
        # close(), and repeated verification leaves the window open.
        w = MW.MigrationWindow(old="ed25519", new="ml-dsa-44",
                               conformance_ok=True)
        for _ in range(3):
            self.assertTrue(w.verify("ed25519"))
            self.assertTrue(w.verify("ml-dsa-44"))
        self.assertTrue(w.open)
        self.assertIsNone(w.state()["closed_at_era"])
        # a separate window WITHOUT conformance still refuses to close:
        w2 = MW.MigrationWindow(old="a", new="b", conformance_ok=False)
        with self.assertRaises(MW.ConformanceRequired):
            w2.close(era=1)

    def test_an_open_window_cannot_be_forced_shut(self):
        w = MW.MigrationWindow(old="a", new="b", conformance_ok=False)
        for _ in range(3):
            with self.assertRaises(MW.ConformanceRequired):
                w.close(era=1)
        self.assertEqual(w.state(), {"old": "a", "new": "b",
                                     "conformance_ok": False,
                                     "open": True, "closed_at_era": None})

    def test_a_window_cannot_start_closed_before_conformance(self):
        with self.assertRaises(MW.ConformanceRequired):
            MW.MigrationWindow(old="a", new="b", conformance_ok=False,
                               open_window=False)

    def test_a_closed_window_is_allowed_after_conformance(self):
        w = MW.MigrationWindow(old="a", new="b", conformance_ok=True,
                               open_window=False)
        self.assertFalse(w.open)
        self.assertEqual(w.verify("b"), "b")
        with self.assertRaises(MW.OldAlgorithmRefused):
            w.verify("a")


if __name__ == "__main__":
    unittest.main(verbosity=2)
