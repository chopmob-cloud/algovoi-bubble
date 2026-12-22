# SPDX-License-Identifier: Apache-2.0
"""A shredded era cannot be brought back by any seed or other era key."""
import os
import shutil
import tempfile
import unittest
from unittest import mock

import bubble_life as BL
import epoch_store as ES
import era_custody as EC

VAULT = bytes([7]) * 32
HAB = b"shred-habitat"


class ShredTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.root, True)
        self.store = ES.EpochStore(os.path.join(self.root, "s"), window=1)
        self.keys, self.blobs = {}, {}
        for era in range(1, 6):
            self.keys[era] = self.store.create(era, vault_key=VAULT)
            self.blobs[era] = BL.seal(self.keys[era], b"r%d" % era, epoch=era, habitat=HAB)

    def _opens(self, key, era):
        try:
            BL.open_(key, self.blobs[era], epoch=era, habitat=HAB)
            return True
        except BL.LifeError:
            return False

    def test_no_other_key_or_its_ratchet_opens_the_era(self):
        for other, key in self.keys.items():
            if other == 3:
                continue
            walked = key
            for step in range(2, 60):
                self.assertFalse(self._opens(walked, 3), (other, step))
                walked = BL.ratchet(walked, step)
        self.assertTrue(self._opens(self.keys[3], 3))  # control

    def test_created_keys_depend_on_nothing_reproducible(self):
        other = ES.EpochStore(os.path.join(self.root, "other"), window=1)
        for era, key in self.keys.items():
            self.assertNotEqual(other.create(era, vault_key=VAULT), key)

    def test_destroy_removes_only_that_era_and_it_stays_destroyed(self):
        self.assertTrue(self.store.destroy(3, vault_key=VAULT))
        fresh = ES.EpochStore(self.store.root, window=1)
        with self.assertRaisesRegex(ES.StoreError, "destroyed"):
            fresh.get(3, vault_key=VAULT)
        with self.assertRaisesRegex(ES.StoreError, "resurrect"):
            fresh.create(3, vault_key=VAULT)
        self.assertEqual(fresh.eras(), [1, 2, 4, 5])
        self.assertFalse(fresh.destroy(3, vault_key=VAULT))
        for era in (1, 2, 4, 5):
            self.assertEqual(fresh.get(era, vault_key=VAULT), self.keys[era])

    def test_wrong_vault_key_and_unknown_era_destroy_nothing(self):
        with self.assertRaises(ES.StoreError):
            self.store.destroy(3, vault_key=bytes(32))
        with self.assertRaisesRegex(ES.StoreError, "unknown era"):
            self.store.destroy(99, vault_key=VAULT)
        self.assertEqual(self.store.eras(), [1, 2, 3, 4, 5])
        self.assertEqual(self.store.get(3, vault_key=VAULT), self.keys[3])

    def test_interrupted_destroy_refuses_reads_then_completes(self):
        with mock.patch.object(ES.os, "remove", side_effect=OSError("boom")):
            with self.assertRaises(ES.StoreError):
                self.store.destroy(3, vault_key=VAULT)
        with self.assertRaisesRegex(ES.StoreError, "pending"):
            self.store.get(3, vault_key=VAULT)
        self.assertTrue(self.store.destroy(3, vault_key=VAULT))
        self.assertNotIn(3, self.store.eras())

    def test_limit_a_backup_of_the_store_still_recovers(self):
        backup = os.path.join(self.root, "backup")
        shutil.copytree(self.store.root, backup)
        self.store.destroy(3, vault_key=VAULT)
        key = ES.EpochStore(backup, window=1).get(3, vault_key=VAULT)
        self.assertTrue(self._opens(key, 3))

    def test_limit_a_copied_key_still_opens(self):
        self.store.destroy(3, vault_key=VAULT)
        self.assertTrue(self._opens(self.keys[3], 3))

    def test_custody_cannot_seal_but_still_opens_old_data(self):
        seed = bytes(range(32))
        parts = EC.split_root(seed, threshold=2, shares=3)
        args = {"shards": parts["shards"][:2], "metadata": parts["metadata"],
                "era": 4, "habitat": HAB}
        with self.assertRaisesRegex(EC.CustodyValidationError, "root-derived key was removed"):
            EC.seal_with_shares(b"new", **args)
        old = BL.seal(BL.key_at(seed, 4), b"old", epoch=4, habitat=HAB)
        self.assertEqual(EC.open_with_shares(old, **args), b"old")


if __name__ == "__main__":
    unittest.main()
