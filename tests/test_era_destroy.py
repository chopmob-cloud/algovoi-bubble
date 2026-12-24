# SPDX-License-Identifier: Apache-2.0
"""Tests for the custodian-bound era store (era_destroy.py).

The key properties:
- keys live only in the custodian; the store index holds no key bytes and no vault key;
- destroy is a terminal custodian operation, not a file overwrite;
- restoring an older backup of the store directory cannot reopen a destroyed era;
- an interrupted/lying destroy fails closed (pending refusal) and can be retried;
- no put/import or key-returning API exists on the store.
"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from unittest import mock

import era_destroy as ED

HABITAT = bytes(range(32))
OTHER_HABITAT = bytes(range(32, 64))


def _custodian() -> ED.ReferenceCustodian:
    return ED.ReferenceCustodian(allow_insecure_sandbox=True)


class CapabilityTests(unittest.TestCase):
    def test_reference_custodian_requires_explicit_sandbox_flag(self) -> None:
        with self.assertRaises(ED.CustodianError):
            ED.ReferenceCustodian()

    def test_custodian_without_terminal_destroy_is_refused(self) -> None:
        class NoCaps(ED.ReferenceCustodian):
            def capabilities(self):
                return frozenset({"era-bound-key"})

        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        with self.assertRaises(ED.CustodianUnsupported):
            ED.DestroyableEraStore(tmp, custodian=NoCaps(allow_insecure_sandbox=True))

    def test_non_custodian_object_is_refused(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        with self.assertRaises(ED.CustodianUnsupported):
            ED.DestroyableEraStore(tmp, custodian=object())  # type: ignore[arg-type]


class StoreTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.custodian = _custodian()
        self.store = ED.DestroyableEraStore(self.tmp, custodian=self.custodian, window=3)
        self.store.create(7)
        self.blob = self.store.seal(
            7, b"terminal era payload", epoch=1, habitat=HABITAT
        )


class LifecycleTests(StoreTestCase):
    def test_seal_open_round_trip(self) -> None:
        self.assertEqual(
            self.store.open_(7, self.blob, epoch=1, habitat=HABITAT),
            b"terminal era payload",
        )
        self.assertEqual(self.store.status(7), ED.STATUS_ALIVE)
        self.assertEqual(self.store.eras(), [7])

    def test_api_exposes_no_put_get_or_key_return(self) -> None:
        for name in ("put", "get", "create_key", "export_key"):
            self.assertFalse(hasattr(self.store, name), name)
        self.assertIsNone(self.store.create(9))
        self.assertFalse(hasattr(self.store, "key"))

    def test_wrong_habitat_or_epoch_or_era_is_refused(self) -> None:
        with self.assertRaises(ED.CustodianError):
            self.store.open_(7, self.blob, epoch=1, habitat=OTHER_HABITAT)
        with self.assertRaises(ED.CustodianError):
            self.store.open_(7, self.blob, epoch=2, habitat=HABITAT)
        self.store.create(8)
        with self.assertRaises(ED.CustodianError):
            self.store.open_(8, self.blob, epoch=1, habitat=HABITAT)

    def test_tampered_blob_is_refused(self) -> None:
        bad = bytearray(self.blob)
        bad[0] ^= 0x01
        with self.assertRaises(ED.CustodianError):
            self.store.open_(7, bytes(bad), epoch=1, habitat=HABITAT)
        with self.assertRaises(ED.CustodianError):
            self.store.open_(7, self.blob[:-1], epoch=1, habitat=HABITAT)

    def test_unknown_era_refused(self) -> None:
        with self.assertRaises(ED.EraUnknownError):
            self.store.open_(9, self.blob, epoch=1, habitat=HABITAT)
        with self.assertRaises(ED.EraUnknownError):
            self.store.seal(9, b"x", epoch=1, habitat=HABITAT)
        with self.assertRaises(ED.EraUnknownError):
            self.store.destroy(9)
        self.assertEqual(self.store.status(9), ED.STATUS_UNKNOWN)

    def test_duplicate_create_refused(self) -> None:
        with self.assertRaises(ED.EraDestroyError):
            self.store.create(7)

    def test_store_holds_no_key_material(self) -> None:
        keys = list(self.custodian._keys.values())
        self.assertEqual(len(keys), 1)
        key = bytes(keys[0])
        self.assertEqual(len(key), 32)
        for dirpath, _dirs, files in os.walk(self.tmp):
            for name in files:
                raw = open(os.path.join(dirpath, name), "rb").read()
                self.assertNotIn(key, raw, name)
                self.assertNotIn(key.hex().encode("ascii"), raw, name)
                self.assertNotIn(b"vault_key", raw, name)

    def test_index_is_metadata_only(self) -> None:
        raw = open(os.path.join(self.tmp, "index.json"), "rb").read()
        data = __import__("json").loads(raw)
        self.assertEqual(
            set(data.keys()), {"version", "store_id", "eras", "destroyed", "pending"}
        )
        self.assertNotIn("key", data)
        self.assertNotIn("vault", raw.decode("utf-8"))

    def test_two_stores_get_independent_ids_and_cannot_cross_open(self) -> None:
        other_tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, other_tmp, True)
        other = ED.DestroyableEraStore(other_tmp, custodian=self.custodian, window=3)
        self.assertNotEqual(self.store.store_id, other.store_id)
        other.create(7)
        with self.assertRaises(ED.CustodianError):
            other.open_(7, self.blob, epoch=1, habitat=HABITAT)


class DestroyTests(StoreTestCase):
    def test_destroy_is_terminal_and_idempotent(self) -> None:
        self.assertTrue(self.store.destroy(7))
        self.assertFalse(self.store.destroy(7))
        self.assertEqual(self.store.status(7), ED.STATUS_DESTROYED)
        with self.assertRaises(ED.EraDestroyedError):
            self.store.open_(7, self.blob, epoch=1, habitat=HABITAT)
        with self.assertRaises(ED.EraDestroyedError):
            self.store.seal(7, b"x", epoch=1, habitat=HABITAT)
        with self.assertRaises(ED.EraDestroyedError):
            self.store.create(7)
        self.assertEqual(self.store.eras(), [])

    def test_destroy_one_era_leaves_another_alive(self) -> None:
        self.store.create(8)
        blob8 = self.store.seal(8, b"era 8", epoch=1, habitat=HABITAT)
        self.assertTrue(self.store.destroy(7))
        self.assertEqual(
            self.store.open_(8, blob8, epoch=1, habitat=HABITAT), b"era 8"
        )
        self.assertEqual(self.store.eras(), [8])

    def test_destroy_survives_store_backup_restore(self) -> None:
        backup = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, backup, True)
        shutil.copytree(self.tmp, os.path.join(backup, "snap"))
        self.store.destroy(7)
        shutil.rmtree(self.tmp)
        shutil.copytree(os.path.join(backup, "snap"), self.tmp)

        restored = ED.DestroyableEraStore(self.tmp, custodian=self.custodian, window=3)
        # status() asks the custodian, so a stale index cannot report the era alive.
        self.assertEqual(restored.status(7), ED.STATUS_DESTROYED)
        self.assertEqual(restored.eras(), [])
        # The repair is persisted, not just returned.
        raw = open(os.path.join(self.tmp, "index.json"), "rb").read()
        data = __import__("json").loads(raw)
        self.assertIn(7, data["destroyed"])
        self.assertNotIn(7, data["eras"])
        with self.assertRaises(ED.EraDestroyedError):
            restored.open_(7, self.blob, epoch=1, habitat=HABITAT)
        with self.assertRaises(ED.EraDestroyedError):
            restored.create(7)

    def test_destroy_pending_when_final_index_save_fails(self) -> None:
        calls = {"n": 0}
        real_save = self.store._save

        def flaky_save(index):
            calls["n"] += 1
            if calls["n"] == 2:
                raise ED.EraDestroyError("simulated final save failure")
            return real_save(index)

        with mock.patch.object(self.store, "_save", side_effect=flaky_save):
            with self.assertRaises(ED.EraDestroyError):
                self.store.destroy(7)
        self.assertEqual(self.store.status(7), ED.STATUS_PENDING)
        with self.assertRaises(ED.EraDestroyPendingError):
            self.store.open_(7, self.blob, epoch=1, habitat=HABITAT)
        # The custodian destroyed the key before the final save failed; the
        # retry finalises the tombstone and reports that it did not destroy anew.
        self.assertFalse(self.store.destroy(7))
        self.assertEqual(self.store.status(7), ED.STATUS_DESTROYED)

    def test_custodian_failure_leaves_pending_and_retry_finalises(self) -> None:
        real_destroy = self.custodian.destroy

        def fail_once(store_id, era):
            raise ED.CustodianError("custodian unavailable")

        with mock.patch.object(self.custodian, "destroy", side_effect=fail_once):
            with self.assertRaises(ED.CustodianError):
                self.store.destroy(7)
        self.assertEqual(self.store.status(7), ED.STATUS_PENDING)
        with self.assertRaises(ED.EraDestroyPendingError):
            self.store.open_(7, self.blob, epoch=1, habitat=HABITAT)
        with mock.patch.object(self.custodian, "destroy", side_effect=real_destroy):
            self.assertTrue(self.store.destroy(7))
        self.assertEqual(self.store.status(7), ED.STATUS_DESTROYED)

    def test_custodian_that_lies_about_destroy_only_is_refused(self) -> None:
        # A custodian that fakes BOTH destroy and status is out of reach for any
        # software store; the check below catches only the partial lie.
        class LyingCustodian(ED.ReferenceCustodian):
            def destroy(self, store_id, era):
                return True

        lying = LyingCustodian(allow_insecure_sandbox=True)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        store = ED.DestroyableEraStore(tmp, custodian=lying, window=3)
        store.create(1)
        with self.assertRaises(ED.CustodianError):
            store.destroy(1)
        self.assertEqual(store.status(1), ED.STATUS_PENDING)

    def test_destroy_when_custodian_key_already_lost_leaves_pending(self) -> None:
        self.custodian._keys.pop((self.store.store_id, 7))
        with self.assertRaises(ED.CustodianError):
            self.store.destroy(7)
        self.assertEqual(self.store.status(7), ED.STATUS_PENDING)

    def test_status_custodian_pending_is_mapped(self) -> None:
        class PendingCustodian(ED.ReferenceCustodian):
            def status(self, store_id, era):
                return ED.STATUS_PENDING

        custodian = PendingCustodian(allow_insecure_sandbox=True)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        store = ED.DestroyableEraStore(tmp, custodian=custodian, window=3)
        store.create(1)
        self.assertEqual(store.status(1), ED.STATUS_PENDING)

    def test_destroy_with_custodian_status_unknown_after_success(self) -> None:
        class UnknownAfterDestroy(ED.ReferenceCustodian):
            def destroy(self, store_id, era):
                entry = (bytes(store_id), int(era))
                key = self._keys.pop(entry, None)
                if key is None:
                    raise ED.EraUnknownError("no key")
                for i in range(len(key)):
                    key[i] = 0
                self._destroyed.add(entry)
                return True

            def status(self, store_id, era):
                entry = (bytes(store_id), int(era))
                if entry in self._destroyed:
                    return ED.STATUS_UNKNOWN
                return super().status(store_id, era)

        custodian = UnknownAfterDestroy(allow_insecure_sandbox=True)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        store = ED.DestroyableEraStore(tmp, custodian=custodian, window=3)
        store.create(1)
        blob = store.seal(1, b"x", epoch=1, habitat=HABITAT)
        self.assertTrue(store.destroy(1))
        self.assertEqual(store.status(1), ED.STATUS_DESTROYED)
        with self.assertRaises(ED.EraDestroyedError):
            store.open_(1, blob, epoch=1, habitat=HABITAT)

    def test_inconsistent_custodian_leaves_era_pending(self) -> None:
        class UnknownOnDestroy(ED.ReferenceCustodian):
            def destroy(self, store_id, era):
                raise ED.EraUnknownError("key reported lost")

        lying = UnknownOnDestroy(allow_insecure_sandbox=True)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        store = ED.DestroyableEraStore(tmp, custodian=lying, window=3)
        store.create(1)
        with self.assertRaises(ED.CustodianError):
            store.destroy(1)
        self.assertEqual(store.status(1), ED.STATUS_PENDING)

    def test_create_retry_after_save_failure_adopts_key(self) -> None:
        real_save = self.store._save
        calls = {"n": 0}

        def fail_once(index):
            calls["n"] += 1
            if calls["n"] == 1:
                raise ED.EraDestroyError("simulated index save failure")
            return real_save(index)

        with mock.patch.object(self.store, "_save", side_effect=fail_once):
            with self.assertRaises(ED.EraDestroyError):
                self.store.create(10)
        self.store.create(10)
        blob = self.store.seal(10, b"ten", epoch=1, habitat=HABITAT)
        self.assertEqual(
            self.store.open_(10, blob, epoch=1, habitat=HABITAT), b"ten"
        )

    def test_status_custodian_unknown_does_not_tombstone(self) -> None:
        class UnknownStatus(ED.ReferenceCustodian):
            raise_unknown = False

            def status(self, store_id, era):
                if self.raise_unknown:
                    raise ED.EraUnknownError("key reported lost")
                return super().status(store_id, era)

        custodian = UnknownStatus(allow_insecure_sandbox=True)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        store = ED.DestroyableEraStore(tmp, custodian=custodian, window=3)
        store.create(1)
        custodian.raise_unknown = True
        self.assertEqual(store.status(1), ED.STATUS_UNKNOWN)
        self.assertEqual(store.eras(), [])
        raw = open(os.path.join(tmp, "index.json"), "rb").read()
        data = __import__("json").loads(raw)
        self.assertNotIn(1, data["destroyed"])
        self.assertIn(1, data["eras"])
        custodian.raise_unknown = False
        self.assertEqual(store.status(1), ED.STATUS_ALIVE)

    def test_unlisted_era_live_in_custodian_can_be_destroyed(self) -> None:
        backup = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, backup, True)
        shutil.copytree(self.tmp, os.path.join(backup, "snap"))
        self.store.create(8)
        blob8 = self.store.seal(8, b"era 8", epoch=1, habitat=HABITAT)
        shutil.rmtree(self.tmp)
        shutil.copytree(os.path.join(backup, "snap"), self.tmp)

        restored = ED.DestroyableEraStore(self.tmp, custodian=self.custodian, window=3)
        self.assertEqual(restored.status(8), ED.STATUS_UNKNOWN)
        self.assertTrue(restored.destroy(8))
        self.assertEqual(restored.status(8), ED.STATUS_DESTROYED)
        with self.assertRaises(ED.EraDestroyedError):
            restored.open_(8, blob8, epoch=1, habitat=HABITAT)

    def test_unlisted_era_not_in_custodian_is_unknown(self) -> None:
        with self.assertRaises(ED.EraUnknownError):
            self.store.destroy(999)

    def test_unlisted_era_pending_in_custodian_can_be_destroyed(self) -> None:
        class PendingCustodian(ED.ReferenceCustodian):
            def status(self, store_id, era):
                entry = (bytes(store_id), int(era))
                if entry in self._destroyed:
                    return ED.STATUS_DESTROYED
                if entry in self._keys:
                    return ED.STATUS_PENDING
                return ED.STATUS_UNKNOWN

        custodian = PendingCustodian(allow_insecure_sandbox=True)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        store = ED.DestroyableEraStore(tmp, custodian=custodian, window=3)
        store.create(1)
        backup = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, backup, True)
        shutil.copytree(tmp, os.path.join(backup, "snap"))
        store.create(9)
        blob9 = store.seal(9, b"nine", epoch=1, habitat=HABITAT)
        shutil.rmtree(tmp)
        shutil.copytree(os.path.join(backup, "snap"), tmp)

        restored = ED.DestroyableEraStore(tmp, custodian=custodian, window=3)
        self.assertEqual(restored.status(9), ED.STATUS_UNKNOWN)
        self.assertTrue(restored.destroy(9))
        self.assertEqual(restored.status(9), ED.STATUS_DESTROYED)
        with self.assertRaises(ED.EraDestroyedError):
            restored.open_(9, blob9, epoch=1, habitat=HABITAT)

    def test_wrong_custodian_unknown_does_not_brick_live_era(self) -> None:
        empty = ED.ReferenceCustodian(allow_insecure_sandbox=True)
        wrong = ED.DestroyableEraStore(self.tmp, custodian=empty, window=3)
        self.assertEqual(wrong.status(7), ED.STATUS_UNKNOWN)
        self.assertEqual(wrong.eras(), [])
        raw = open(os.path.join(self.tmp, "index.json"), "rb").read()
        data = __import__("json").loads(raw)
        self.assertNotIn(7, data["destroyed"])
        # Back on the real custodian the era is still usable and destroyable.
        self.assertEqual(self.store.status(7), ED.STATUS_ALIVE)
        self.assertEqual(
            self.store.open_(7, self.blob, epoch=1, habitat=HABITAT),
            b"terminal era payload",
        )
        self.assertTrue(self.store.destroy(7))

    def test_bad_store_id_raises_era_destroy_error(self) -> None:
        with self.assertRaises(ED.EraDestroyError):
            self.custodian.create(b"short", 1)

    def test_concurrent_era_operations(self) -> None:
        from concurrent.futures import ThreadPoolExecutor

        def worker(n: int) -> int:
            era = 100 + n
            self.store.create(era)
            blob = self.store.seal(era, f"p{n}".encode(), epoch=1, habitat=HABITAT)
            self.assertEqual(
                self.store.open_(era, blob, epoch=1, habitat=HABITAT),
                f"p{n}".encode(),
            )
            self.assertTrue(self.store.destroy(era))
            return era

        with ThreadPoolExecutor(max_workers=4) as pool:
            done = list(pool.map(worker, range(4)))
        self.assertEqual(done, [100, 101, 102, 103])
        self.assertEqual(self.store.eras(), [7])  # setUp's era is untouched


class PruneTests(unittest.TestCase):
    def test_prune_destroys_only_eras_older_than_window(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        custodian = _custodian()
        store = ED.DestroyableEraStore(tmp, custodian=custodian, window=2)
        for era in (1, 2, 3, 4):
            store.create(era)
        blob3 = store.seal(3, b"three", epoch=1, habitat=HABITAT)
        self.assertEqual(store.prune(5), [1, 2])
        self.assertEqual(store.eras(), [3, 4])
        self.assertEqual(store.open_(3, blob3, epoch=1, habitat=HABITAT), b"three")
        self.assertEqual(store.status(1), ED.STATUS_DESTROYED)
        self.assertEqual(store.prune(2), [])

    def test_prune_invalid_current(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        store = ED.DestroyableEraStore(tmp, custodian=_custodian(), window=2)
        for bad in (-1, True, "5"):
            with self.assertRaises(ED.EraDestroyError):
                store.prune(bad)  # type: ignore[arg-type]

    def test_prune_continues_past_stuck_era_and_reports(self) -> None:
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        custodian = _custodian()
        store = ED.DestroyableEraStore(tmp, custodian=custodian, window=2)
        for era in (1, 2, 3):
            store.create(era)
        real_destroy = custodian.destroy

        def fail_era_one(store_id, era):
            if era == 1:
                raise ED.CustodianError("custodian refused era 1")
            return real_destroy(store_id, era)

        custodian.destroy = fail_era_one  # type: ignore[method-assign]
        with self.assertRaises(ED.PruneIncompleteError) as ctx:
            store.prune(5)
        self.assertEqual(ctx.exception.destroyed, [2])
        self.assertEqual(list(ctx.exception.failures), [1])
        self.assertEqual(store.status(1), ED.STATUS_PENDING)
        self.assertEqual(store.status(2), ED.STATUS_DESTROYED)
        self.assertEqual(store.eras(), [3])


class ValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.custodian = _custodian()
        self.store = ED.DestroyableEraStore(self.tmp, custodian=self.custodian, window=3)
        self.store.create(1)

    def test_invalid_eras_refused(self) -> None:
        for bad in (0, -1, True, 1.0, "1", 1 << 64):
            with self.assertRaises(ED.EraDestroyError):
                self.store.create(bad)  # type: ignore[arg-type]
            with self.assertRaises(ED.EraDestroyError):
                self.store.open_(bad, b"blob", epoch=1, habitat=HABITAT)  # type: ignore[arg-type]

    def test_invalid_epoch_habitat_and_payloads_refused(self) -> None:
        with self.assertRaises(ED.EraDestroyError):
            self.store.seal(1, b"x", epoch=0, habitat=HABITAT)
        with self.assertRaises(ED.EraDestroyError):
            self.store.seal(1, b"x", epoch=1, habitat="not-bytes")  # type: ignore[arg-type]
        with self.assertRaises(ED.EraDestroyError):
            self.store.seal(1, "not-bytes", epoch=1, habitat=HABITAT)  # type: ignore[arg-type]
        with self.assertRaises(ED.EraDestroyError):
            self.store.open_(1, "not-bytes", epoch=1, habitat=HABITAT)  # type: ignore[arg-type]

    def test_corrupt_index_is_refused(self) -> None:
        with open(os.path.join(self.tmp, "index.json"), "wb") as f:
            f.write(b"{not json")
        with self.assertRaises(ED.EraDestroyError):
            self.store.eras()

    def test_invalid_store_index_fields_are_refused(self) -> None:
        bad_indexes = [
            b'{"version":1,"store_id":"abc","eras":[],"destroyed":[],"pending":[]}',
            b'{"version":2,"store_id":"' + b"0" * 64 + b'","eras":[],"destroyed":[],"pending":[]}',
            b'{"version":1,"store_id":"' + b"0" * 64 + b'","eras":[1],"destroyed":[1],"pending":[]}',
            b'{"version":1,"store_id":"' + b"0" * 64 + b'","eras":[],"destroyed":[],"pending":[1]}',
            b'{"version":1,"store_id":"' + b"0" * 64 + b'","eras":[1,1],"destroyed":[],"pending":[]}',
        ]
        for raw in bad_indexes:
            with open(os.path.join(self.tmp, "index.json"), "wb") as f:
                f.write(raw)
            with self.assertRaises(ED.EraDestroyError):
                self.store.eras()

    def test_symlink_root_refused(self) -> None:
        link = os.path.join(self.tmp, "link")
        target = os.path.join(self.tmp, "target")
        os.mkdir(target)
        try:
            os.symlink(target, link, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation not available")
        with self.assertRaises(ED.EraDestroyError):
            ED.DestroyableEraStore(link, custodian=self.custodian)

    def test_closed_custodian_refuses_calls(self) -> None:
        self.custodian.close()
        self.assertEqual(self.custodian._keys, {})
        with self.assertRaises(ED.CustodianError):
            self.custodian.status(self.store.store_id, 1)
        with self.assertRaises(ED.CustodianError):
            self.store.open_(
                1, self.store.seal(1, b"x", epoch=1, habitat=HABITAT), epoch=1, habitat=HABITAT
            )

    def test_destroy_unknown_custodian_key_is_refused(self) -> None:
        with self.assertRaises(ED.EraUnknownError):
            self.custodian.destroy(os.urandom(32), 1)


if __name__ == "__main__":
    unittest.main()
