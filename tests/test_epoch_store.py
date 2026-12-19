# SPDX-License-Identifier: Apache-2.0
"""Gate for the retained-era store: the 91 keys dormancy(30,90) promises to keep.

The policy decided that 91 eras of key material stay usable after a month's neglect. That promise is
only safe if the material is (a) never on disk in the clear, (b) usable only with a vault key that in
production is the shard-derived KEK, and (c) genuinely destroyed on a rolling window — with no
resurrection path afterwards.

Properties the gate fixes:
- an era key round-trips under the vault key and does not appear on disk verbatim;
- the wrong vault key opens nothing;
- `get` outside the retained window is refused even if the file is there;
- `prune` destroys eras older than the window and returns exactly what it destroyed;
- a destroyed era stays destroyed: `get` refuses, and `put` refuses to resurrect it;
- state survives a reopen, because the nightly strand is a different process every night.
"""

from __future__ import annotations

import os
import tempfile
import threading
import unittest

import epoch_store as ES

VAULT = bytes(range(32))
OTHER_VAULT = bytes(range(32, 64))
KEY = bytes(range(64, 96))


class RoundTripTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.store = ES.EpochStore(self.tmp, window=3)

    def test_a_key_round_trips(self) -> None:
        self.store.put(1, KEY, vault_key=VAULT)
        self.assertEqual(self.store.get(1, vault_key=VAULT), KEY)

    def test_the_key_is_not_on_disk_in_the_clear(self) -> None:
        import base64
        self.store.put(1, KEY, vault_key=VAULT)
        encoded = (KEY.hex().encode(), base64.b64encode(KEY), base64.urlsafe_b64encode(KEY))
        for root, _dirs, files in os.walk(self.tmp):
            for f in files:
                body = open(os.path.join(root, f), "rb").read()
                for variant in (KEY, *encoded):
                    self.assertNotIn(variant, body, f"{f} contains the era key verbatim or encoded")

    def test_the_wrong_vault_key_opens_nothing(self) -> None:
        self.store.put(1, KEY, vault_key=VAULT)
        with self.assertRaises(ES.StoreError):
            self.store.get(1, vault_key=OTHER_VAULT)

    def test_an_unknown_era_is_refused_not_defaulted(self) -> None:
        with self.assertRaises(ES.StoreError):
            self.store.get(9, vault_key=VAULT)

    def test_state_survives_a_reopen(self) -> None:
        self.store.put(2, KEY, vault_key=VAULT)
        reopened = ES.EpochStore(self.tmp, window=3)
        self.assertEqual(reopened.get(2, vault_key=VAULT), KEY)
        self.assertEqual(reopened.eras(), [2])

    def test_eras_ignores_non_canonical_names(self) -> None:
        self.store.put(2, KEY, vault_key=VAULT)
        for name in ("1", "abc", "000000000000", "000000000002x", "00000000003", "0000000000002"):
            with open(os.path.join(self.tmp, name), "wb") as fh:
                fh.write(b"stray")
        self.assertEqual(self.store.eras(), [2])

    def test_eras_accepts_large_canonical_era_names(self) -> None:
        for era in (2, 10**12, 10**12 + 1):
            self.store.put(era, KEY, vault_key=VAULT)
        self.assertEqual(self.store.eras(), [2, 10**12, 10**12 + 1])
        self.assertEqual(self.store.get(10**12, vault_key=VAULT), KEY)

    def test_an_existing_broad_store_directory_is_tightened(self) -> None:
        if os.name != "posix":
            self.skipTest("POSIX mode bits only")
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.join(tmp, "store")
            os.mkdir(root, 0o777)
            os.chmod(root, 0o777)
            ES.EpochStore(root, window=3)
            self.assertEqual(os.stat(root).st_mode & 0o777, 0o700)


class ValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.store = ES.EpochStore(self.tmp, window=3)

    def test_an_era_key_must_be_thirty_two_bytes(self) -> None:
        for key in (b"short", b"x" * 31, b"x" * 33):
            with self.subTest(length=len(key)):
                with self.assertRaises(ES.StoreError):
                    self.store.put(1, key, vault_key=VAULT)

    def test_an_era_must_be_positive(self) -> None:
        for era in (0, -1):
            with self.subTest(era=era):
                with self.assertRaises(ES.StoreError):
                    self.store.put(era, KEY, vault_key=VAULT)

    def test_a_window_below_one_is_refused(self) -> None:
        for window in (0, -1):
            with self.subTest(window=window):
                with self.assertRaises(ES.StoreError):
                    ES.EpochStore(tempfile.mkdtemp(), window=window)

    def test_writing_the_same_era_twice_is_refused(self) -> None:
        self.store.put(1, KEY, vault_key=VAULT)
        with self.assertRaises(ES.StoreError):
            self.store.put(1, bytes(32), vault_key=VAULT)


class WindowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.store = ES.EpochStore(self.tmp, window=3)
        for era in range(1, 11):
            self.store.put(era, bytes([era]) * 32, vault_key=VAULT)

    def test_an_era_older_than_the_window_is_refused_before_any_prune(self) -> None:
        with self.assertRaises(ES.StoreError):
            self.store.get(1, vault_key=VAULT, current=10)
        with self.assertRaises(ES.StoreError):
            self.store.get(6, vault_key=VAULT, current=10)

    def test_an_era_inside_the_window_is_served(self) -> None:
        self.assertEqual(self.store.get(8, vault_key=VAULT, current=10), bytes([8]) * 32)
        self.assertEqual(self.store.get(7, vault_key=VAULT, current=10), bytes([7]) * 32)

    def test_a_future_era_is_refused(self) -> None:
        with self.assertRaises(ES.StoreError):
            self.store.get(10, vault_key=VAULT, current=9)
        self.assertEqual(self.store.get(10, vault_key=VAULT, current=10), bytes([10]) * 32)

    def test_prune_destroys_exactly_the_eras_below_the_window(self) -> None:
        destroyed = self.store.prune(10, vault_key=VAULT)
        self.assertEqual(destroyed, [1, 2, 3, 4, 5, 6])
        self.assertEqual(self.store.eras(), [7, 8, 9, 10])

    def test_window_ninety_keeps_ninety_one_keys_like_dormancy(self) -> None:
        from bubble_life import dormancy, openable
        with tempfile.TemporaryDirectory() as tmp:
            store = ES.EpochStore(tmp, window=90)
            for era in range(1, 101):
                store.put(era, bytes([era]) * 32, vault_key=VAULT)
            policy = dormancy(stale_after_days=30, destroy_after_days=90)
            self.assertTrue(openable(policy, blob_epoch=10, current_epoch=100, days_idle=30))
            self.assertFalse(openable(policy, blob_epoch=9, current_epoch=100, days_idle=30))
            self.assertEqual(store.get(10, vault_key=VAULT, current=100), bytes([10]) * 32)
            with self.assertRaises(ES.StoreError):
                store.get(9, vault_key=VAULT, current=100)
            self.assertEqual(store.prune(100, vault_key=VAULT), list(range(1, 10)))
            self.assertEqual(store.eras(), list(range(10, 101)))

    def test_prune_is_idempotent(self) -> None:
        self.store.prune(10, vault_key=VAULT)
        self.assertEqual(self.store.prune(10, vault_key=VAULT), [])

    def test_a_destroyed_era_stays_destroyed(self) -> None:
        self.store.prune(10, vault_key=VAULT)
        with self.assertRaises(ES.StoreError):
            self.store.get(3, vault_key=VAULT)
        with self.assertRaises(ES.StoreError):
            self.store.put(3, bytes(32), vault_key=VAULT)

    def test_partial_destruction_stays_pending_and_retries_to_completion(self) -> None:
        from unittest import mock
        real_remove = os.remove
        failed = [False]

        def flaky(path):
            if path.endswith(f"{2:012d}") and not failed[0]:
                failed[0] = True
                raise OSError("simulated deletion failure")
            return real_remove(path)

        with mock.patch("os.remove", side_effect=flaky):
            with self.assertRaises(ES.StoreError):
                self.store.prune(10, vault_key=VAULT)
        reopened = ES.EpochStore(self.tmp, window=3)
        with self.assertRaises(ES.StoreError):
            reopened.get(2, vault_key=VAULT)
        with self.assertRaises(ES.StoreError):
            reopened.put(2, bytes([2]) * 32, vault_key=VAULT)
        destroyed = reopened.prune(10, vault_key=VAULT)
        self.assertIn(2, destroyed)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, f"{2:012d}")))
        self.assertEqual(reopened.eras(), [7, 8, 9, 10])

    def test_a_partial_zero_overwrite_still_retries_to_completion(self) -> None:
        from unittest import mock
        real_remove = os.remove
        observed_zeroed = []

        def flaky(path):
            if path.endswith(f"{2:012d}"):
                data = open(path, "rb").read()
                observed_zeroed.append(len(data) > 0 and data == b"\x00" * len(data))
                raise OSError("simulated deletion failure")
            return real_remove(path)

        with mock.patch("os.remove", side_effect=flaky):
            with self.assertRaises(ES.StoreError):
                self.store.prune(10, vault_key=VAULT)
        self.assertTrue(observed_zeroed and all(observed_zeroed),
                        "era file was not zero-overwritten before removal")
        era2 = os.path.join(self.tmp, f"{2:012d}")
        self.assertTrue(os.path.exists(era2))
        # Simulate a crash part-way through the zero-overwrite: a tombstoned file that is no
        # longer valid ciphertext and is not all zeros.
        with open(era2, "wb") as fh:
            fh.write(b"\x00" * 7 + b"partially erased key material")
        reopened = ES.EpochStore(self.tmp, window=3)
        destroyed = reopened.prune(10, vault_key=VAULT)
        self.assertIn(2, destroyed)
        self.assertFalse(os.path.exists(era2))
        self.assertEqual(reopened.eras(), [7, 8, 9, 10])

    def test_wrong_vault_key_cannot_complete_a_pending_tombstone(self) -> None:
        from unittest import mock
        real_remove = os.remove

        def flaky(path):
            if path.endswith(f"{2:012d}"):
                raise OSError("simulated deletion failure")
            return real_remove(path)

        with mock.patch("os.remove", side_effect=flaky):
            with self.assertRaises(ES.StoreError):
                self.store.prune(10, vault_key=VAULT)
        reopened = ES.EpochStore(self.tmp, window=3)
        era2 = os.path.join(self.tmp, f"{2:012d}")
        with self.assertRaises(ES.StoreError):
            reopened.prune(6, vault_key=OTHER_VAULT)
        self.assertTrue(os.path.exists(era2), "a wrong key destroyed a pending era")
        destroyed = reopened.prune(6, vault_key=VAULT)
        self.assertIn(2, destroyed)

    def test_a_pending_era_without_its_proof_fails_closed(self) -> None:
        from unittest import mock
        import json
        real_remove = os.remove

        def flaky(path):
            if path.endswith(f"{2:012d}"):
                raise OSError("simulated deletion failure")
            return real_remove(path)

        with mock.patch("os.remove", side_effect=flaky):
            with self.assertRaises(ES.StoreError):
                self.store.prune(10, vault_key=VAULT)
        index_path = os.path.join(self.tmp, "index.json")
        with open(index_path, encoding="utf-8") as fh:
            index = json.load(fh)
        index.pop("pending_proofs", None)
        with open(index_path, "w", encoding="utf-8") as fh:
            json.dump(index, fh)
        reopened = ES.EpochStore(self.tmp, window=3)
        with self.assertRaises(ES.StoreError):
            reopened.prune(6, vault_key=VAULT)
        self.assertTrue(os.path.exists(os.path.join(self.tmp, f"{2:012d}")))

    def test_a_symlinked_era_path_is_refused_and_not_overwritten(self) -> None:
        if os.name != "posix":
            self.skipTest("symlink test runs on POSIX")
        path = os.path.join(self.tmp, f"{2:012d}")
        with open(path, "rb") as fh:
            ciphertext = fh.read()
        target = os.path.join(self.tmp, "outside.bin")
        with open(target, "wb") as fh:
            fh.write(ciphertext)
        os.remove(path)
        os.symlink(target, path)
        with self.assertRaises(ES.StoreError):
            self.store.prune(10, vault_key=VAULT)
        with open(target, "rb") as fh:
            self.assertEqual(fh.read(), ciphertext)
        self.assertTrue(os.path.islink(path))

    def test_out_of_range_era_is_a_store_error(self) -> None:
        with self.assertRaises(ES.StoreError):
            self.store.put(1 << 64, KEY, vault_key=VAULT)
        with self.assertRaises(ES.StoreError):
            self.store.get(1 << 64, vault_key=VAULT)

    def test_partial_deletion_failure_cannot_resurrect_an_era(self) -> None:
        from unittest import mock
        real_remove = os.remove

        def flaky(path):
            if path.endswith(f"{2:012d}"):
                raise OSError("simulated deletion failure")
            return real_remove(path)

        with mock.patch("os.remove", side_effect=flaky):
            with self.assertRaises(ES.StoreError):
                self.store.prune(10, vault_key=VAULT)
        reopened = ES.EpochStore(self.tmp, window=3)
        self.assertNotIn(1, reopened.eras())
        with self.assertRaises(ES.StoreError):
            reopened.put(1, bytes([1]) * 32, vault_key=VAULT)

    def test_the_destroyed_material_is_gone_from_disk(self) -> None:
        """After a prune the era-3 ciphertext file is gone from disk, not merely hidden by the index."""
        path = os.path.join(self.tmp, f"{3:012d}")
        self.assertTrue(os.path.exists(path), "precondition: era 3 is stored on disk")
        ciphertext = open(path, "rb").read()
        self.assertGreater(len(ciphertext), 12)
        self.store.prune(10, vault_key=VAULT)
        self.assertEqual(self.store.eras(), [7, 8, 9, 10])
        self.assertFalse(os.path.exists(path), "destroyed era file survived on disk")
        self.assertEqual([n for _root, _dirs, files in os.walk(self.tmp) for n in files if n == f"{3:012d}"], [])
        for root, _dirs, files in os.walk(self.tmp):
            for name in files:
                body = open(os.path.join(root, name), "rb").read()
                self.assertNotIn(ciphertext, body,
                                 f"destroyed ciphertext found in {name}")
        with self.assertRaises(ES.StoreError):
            self.store.get(3, vault_key=VAULT)


class PruneAuthenticationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.store = ES.EpochStore(self.tmp, window=3)
        for era in range(1, 11):
            self.store.put(era, bytes([era]) * 32, vault_key=VAULT)

    def test_wrong_vault_key_destroys_nothing(self) -> None:
        with self.assertRaises(ES.StoreError):
            self.store.prune(10, vault_key=OTHER_VAULT)
        self.assertEqual(self.store.eras(), list(range(1, 11)))
        self.assertEqual(self.store.get(1, vault_key=VAULT), bytes([1]) * 32)

    def test_opening_a_swapped_target_is_refused(self) -> None:
        from unittest import mock
        with tempfile.TemporaryDirectory() as tmp:
            first = os.path.join(tmp, "first")
            second = os.path.join(tmp, "second")
            with open(first, "wb") as fh:
                fh.write(b"first\n")
            with open(second, "wb") as fh:
                fh.write(b"second\n")
            real_open = os.open

            def swapped(path, flags, *args, **kwargs):
                if os.path.abspath(path) == os.path.abspath(first):
                    return real_open(second, flags, *args, **kwargs)
                return real_open(path, flags, *args, **kwargs)

            with mock.patch("os.open", side_effect=swapped):
                with self.assertRaises(ES.StoreError):
                    ES._open_regular_file(first, os.O_RDONLY)

    def test_corrupt_era_file_aborts_prune_without_deleting_anything(self) -> None:
        path = os.path.join(self.tmp, f"{2:012d}")
        with open(path, "wb") as fh:
            fh.write(b"corrupt")
        with self.assertRaises(ES.StoreError):
            self.store.prune(10, vault_key=VAULT)
        self.assertEqual(self.store.eras(), list(range(1, 11)))
        self.assertTrue(os.path.exists(os.path.join(self.tmp, f"{1:012d}")))
        self.assertIn(2, self.store.eras())

    def test_a_bad_vault_key_length_is_a_store_error(self) -> None:
        with self.assertRaises(ES.StoreError):
            self.store.put(11, bytes(32), vault_key=b"short")


class ConcurrencyAndFreshnessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()

    def test_stale_handle_cannot_resurrect_a_destroyed_era(self) -> None:
        stale = ES.EpochStore(self.tmp, window=1)
        pruner = ES.EpochStore(self.tmp, window=1)
        stale.put(5, KEY, vault_key=VAULT)
        self.assertEqual(pruner.prune(10, vault_key=VAULT), [5])
        with self.assertRaises(ES.StoreError):
            stale.put(5, KEY, vault_key=VAULT)
        with self.assertRaises(ES.StoreError):
            stale.get(5, vault_key=VAULT)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, f"{5:012d}")))

    def test_stale_handle_refuses_destroyed_era_even_if_file_returns(self) -> None:
        stale_eras = ES.EpochStore(self.tmp, window=1)
        stale_get = ES.EpochStore(self.tmp, window=1)
        pruner = ES.EpochStore(self.tmp, window=1)
        stale_eras.put(5, KEY, vault_key=VAULT)
        path = os.path.join(self.tmp, f"{5:012d}")
        ciphertext = open(path, "rb").read()
        self.assertEqual(pruner.prune(10, vault_key=VAULT), [5])
        with open(path, "wb") as fh:
            fh.write(ciphertext)
        self.assertEqual(stale_eras.eras(), [])
        with self.assertRaises(ES.StoreError):
            stale_get.get(5, vault_key=VAULT)

    def test_concurrent_put_allows_only_one_writer(self) -> None:
        first = ES.EpochStore(self.tmp, window=1)
        second = ES.EpochStore(self.tmp, window=1)
        barrier = threading.Barrier(2)
        outcomes = []
        keys = {id(first): KEY, id(second): bytes([7]) * 32}

        def writer(store):
            barrier.wait()
            try:
                store.put(5, keys[id(store)], vault_key=VAULT)
                outcomes.append(("stored", id(store)))
            except ES.StoreError:
                outcomes.append(("refused", id(store)))

        threads = [threading.Thread(target=writer, args=(s,)) for s in (first, second)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        self.assertEqual(sorted(state for state, _ in outcomes), ["refused", "stored"])
        winner = next(ident for state, ident in outcomes if state == "stored")
        self.assertEqual(first.get(5, vault_key=VAULT), keys[winner])


if __name__ == "__main__":
    unittest.main()
