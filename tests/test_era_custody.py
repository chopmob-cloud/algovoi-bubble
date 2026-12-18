# SPDX-License-Identifier: Apache-2.0
"""Tests for the additive threshold root custody overlay (v0.9.0)."""

from __future__ import annotations

import itertools
import tempfile
import unittest

import bubble_life as BL
import era_custody as EC
import era_kdf as EK
import epoch_store as ES
import shamir_split as SS

SEED = bytes(range(32))
OTHER_SEED = bytes(range(32, 64))
HABITAT = b"probe-habitat"
OTHER_HABITAT = b"other-habitat"
T, N = 3, 5


class ThresholdSplitTests(unittest.TestCase):
    def _split(self, seed=SEED, threshold=T, shares=N):
        return EC.split_root(seed, threshold=threshold, shares=shares)

    def test_all_threshold_combinations_reconstruct(self):
        parts = self._split()
        for combo in itertools.combinations(parts["shards"], T):
            self.assertEqual(EC.reconstruct_root(list(combo), metadata=parts["metadata"]), SEED)

    def test_more_than_threshold_reconstructs(self):
        parts = self._split()
        for count in (T + 1, N):
            self.assertEqual(
                EC.reconstruct_root(list(parts["shards"][:count]), metadata=parts["metadata"]),
                SEED,
            )

    def test_below_threshold_refused(self):
        parts = self._split()
        with self.assertRaises(EC.CustodyValidationError):
            EC.reconstruct_root(list(parts["shards"][: T - 1]), metadata=parts["metadata"])

    def test_empty_shards_refused(self):
        parts = self._split()
        with self.assertRaises(EC.CustodyValidationError):
            EC.reconstruct_root([], metadata=parts["metadata"])

    def test_non_32_byte_and_non_bytes_seed_refused(self):
        for bad in (b"short", b"x" * 31, b"x" * 33, bytearray(SEED), "0" * 32, None, 123):
            with self.assertRaises(EC.CustodyValidationError):
                EC.split_root(bad, threshold=T, shares=N)

    def test_invalid_parameters_refused(self):
        for threshold, shares in ((0, 5), (6, 5), (True, 5), (3, 0), (3, 256), (3, True)):
            with self.assertRaises(EC.CustodyValidationError):
                EC.split_root(SEED, threshold=threshold, shares=shares)

    def test_boundary_parameters_accepted(self):
        one = EC.split_root(SEED, threshold=1, shares=1)
        self.assertEqual(EC.reconstruct_root(one["shards"], metadata=one["metadata"]), SEED)
        many = EC.split_root(SEED, threshold=1, shares=255)
        self.assertEqual(len(many["shards"]), 255)
        self.assertEqual(EC.reconstruct_root([many["shards"][-1]], metadata=many["metadata"]), SEED)

    def test_duplicate_x_refused(self):
        parts = self._split()
        with self.assertRaises(EC.CustodyValidationError):
            EC.reconstruct_root([parts["shards"][0], parts["shards"][0]], metadata=parts["metadata"])

    def test_tampered_shard_refused(self):
        parts = self._split()
        tampered = bytearray(parts["shards"][0])
        tampered[-1] ^= 1
        with self.assertRaises(EC.CustodyValidationError):
            EC.reconstruct_root(
                [bytes(tampered)] + parts["shards"][1:T], metadata=parts["metadata"]
            )

    def test_tampered_and_mispositioned_commitments_refused(self):
        parts = self._split()
        meta = dict(parts["metadata"])
        meta["commitments"] = list(meta["commitments"])
        meta["commitments"][0] = SS.commitment(b"not-a-shard")
        with self.assertRaises(EC.CustodyValidationError):
            EC.reconstruct_root(parts["shards"][:T], metadata=meta)
        meta2 = dict(parts["metadata"])
        meta2["commitments"] = list(meta2["commitments"])
        meta2["commitments"][0], meta2["commitments"][1] = (
            meta2["commitments"][1], meta2["commitments"][0]
        )
        with self.assertRaises(EC.CustodyValidationError):
            EC.reconstruct_root(parts["shards"][:T], metadata=meta2)

    def test_lowered_metadata_k_refused(self):
        parts = self._split()
        meta = dict(parts["metadata"])
        meta["k"] = 2
        with self.assertRaises(EC.CustodyValidationError):
            EC.reconstruct_root(parts["shards"][:2], metadata=meta)

    def test_tampered_metadata_n_and_version_refused(self):
        parts = self._split()
        for field, value in (("n", 6), ("version", 2)):
            meta = dict(parts["metadata"])
            meta[field] = value
            with self.assertRaises(EC.CustodyValidationError):
                EC.reconstruct_root(parts["shards"][:T], metadata=meta)

    def test_malformed_metadata_refused(self):
        parts = self._split()
        for bad in (
            None,
            {},
            "not-a-dict",
            {k: v for k, v in parts["metadata"].items() if k != "k"},
            {**parts["metadata"], "k": "3"},
            {**parts["metadata"], "commitments": "not-a-list"},
            {**parts["metadata"], "commitments": []},
        ):
            with self.assertRaises(EC.CustodyValidationError):
                EC.reconstruct_root(parts["shards"][:T], metadata=bad)

    def test_cross_split_shards_and_metadata_refused(self):
        a = self._split(SEED)
        b = self._split(OTHER_SEED)
        with self.assertRaises(EC.CustodyValidationError):
            EC.reconstruct_root(a["shards"][:T], metadata=b["metadata"])


class RootCustodyTests(unittest.TestCase):
    def setUp(self):
        self.parts = EC.split_root(SEED, threshold=T, shares=N)

    def _custody(self):
        return EC.RootCustody(self.parts["shards"][:T], metadata=self.parts["metadata"])

    def test_key_at_matches_bubble_life(self):
        with self._custody() as c:
            self.assertEqual(c.key_at(7), BL.key_at(SEED, 7))

    def test_derive_era_key_matches_era_kdf(self):
        kwargs = dict(
            suite_id="bubble-test-v1",
            era=7,
            habitat_digest=HABITAT,
            mlkem_ct_digest=b"ct-digest",
            purpose="era",
        )
        with self._custody() as c:
            self.assertEqual(c.derive_era_key(**kwargs), EK.derive_era_key(SEED, **kwargs))

    def test_derive_era_key_field_binding_negative(self):
        base = dict(
            suite_id="bubble-test-v1",
            era=7,
            habitat_digest=HABITAT,
            mlkem_ct_digest=b"ct-digest",
            purpose="era",
        )
        with self._custody() as c:
            expected = c.derive_era_key(**base)
            changes = {
                "suite_id": "bubble-test-v2",
                "era": 8,
                "habitat_digest": OTHER_HABITAT,
                "mlkem_ct_digest": b"other-ct",
                "purpose": "other",
            }
            for field, value in changes.items():
                changed = dict(base)
                changed[field] = value
                self.assertNotEqual(c.derive_era_key(**changed), expected, field)

    def test_seal_open_round_trip_and_cross_paths(self):
        with self._custody() as c:
            blob = c.seal(b"payload", era=7, habitat=HABITAT)
            self.assertEqual(c.open_(blob, era=7, habitat=HABITAT), b"payload")
        direct_blob = BL.seal(BL.key_at(SEED, 7), b"direct", epoch=7, habitat=HABITAT)
        self.assertEqual(
            EC.open_with_shares(
                direct_blob, shards=self.parts["shards"][:T], metadata=self.parts["metadata"],
                era=7, habitat=HABITAT,
            ),
            b"direct",
        )
        share_blob = EC.seal_with_shares(
            b"shared", shards=self.parts["shards"][:T], metadata=self.parts["metadata"],
            era=7, habitat=HABITAT,
        )
        self.assertEqual(
            BL.open_(BL.key_at(SEED, 7), share_blob, epoch=7, habitat=HABITAT), b"shared"
        )

    def test_wrong_era_habitat_and_corrupt_blob_refused(self):
        blob = EC.seal_with_shares(
            b"payload", shards=self.parts["shards"][:T], metadata=self.parts["metadata"],
            era=7, habitat=HABITAT,
        )
        with self.assertRaises(BL.LifeError):
            EC.open_with_shares(
                blob, shards=self.parts["shards"][:T], metadata=self.parts["metadata"],
                era=8, habitat=HABITAT,
            )
        with self.assertRaises(BL.LifeError):
            EC.open_with_shares(
                blob, shards=self.parts["shards"][:T], metadata=self.parts["metadata"],
                era=7, habitat=OTHER_HABITAT,
            )
        corrupt = bytearray(blob)
        corrupt[-1] ^= 1
        with self.assertRaises(BL.LifeError):
            EC.open_with_shares(
                bytes(corrupt), shards=self.parts["shards"][:T], metadata=self.parts["metadata"],
                era=7, habitat=HABITAT,
            )

    def test_wrong_root_refused(self):
        other = EC.split_root(OTHER_SEED, threshold=T, shares=N)
        blob = EC.seal_with_shares(
            b"payload", shards=self.parts["shards"][:T], metadata=self.parts["metadata"],
            era=7, habitat=HABITAT,
        )
        with self.assertRaises(BL.LifeError):
            EC.open_with_shares(
                blob, shards=other["shards"][:T], metadata=other["metadata"],
                era=7, habitat=HABITAT,
            )
        with self._custody() as c:
            self.assertNotEqual(c.key_at(7), BL.key_at(OTHER_SEED, 7))

    def test_prune_removes_store_copy_but_shares_rederive(self):
        with tempfile.TemporaryDirectory() as td:
            store = ES.EpochStore(td, window=1)
            vault = b"v" * 32
            store.put(7, BL.key_at(SEED, 7), vault_key=vault)
            self.assertEqual(store.prune(10, vault_key=vault), [7])
            with self.assertRaises(Exception):
                store.get(7, vault_key=vault)
        with self._custody() as c:
            self.assertEqual(c.key_at(7), BL.key_at(SEED, 7))

    def test_zeroisation_normal_and_exception_and_repr(self):
        ref = None
        with self._custody() as c:
            ref = c
            self.assertNotEqual(bytes(c._buffer), b"\x00" * 32)
            copied = bytes(c._buffer)
            self.assertNotIn(SEED.hex(), repr(c))
            self.assertNotIn(repr(SEED), repr(c))
        self.assertEqual(c._buffer, bytearray(32))
        self.assertNotEqual(copied, b"\x00" * 32)
        with self.assertRaises(EC.CustodyClosedError):
            ref.key_at(7)

        exc_ref = None
        with self.assertRaises(RuntimeError):
            with self._custody() as c2:
                exc_ref = c2
                self.assertNotEqual(bytes(c2._buffer), b"\x00" * 32)
                raise RuntimeError("boom")
        self.assertEqual(exc_ref._buffer, bytearray(32))
        with self.assertRaises(EC.CustodyClosedError):
            exc_ref.seal(b"x", era=7, habitat=HABITAT)

    def test_use_after_exit_failed_enter_reentry_and_nested_refused(self):
        with self._custody() as c:
            with self.assertRaises(EC.CustodyClosedError):
                c.__enter__()
            with self.assertRaises(EC.CustodyClosedError):
                with c:
                    pass
        for name, args, kwargs in (
            ("key_at", (7,), {}),
            ("seal", (b"x",), {"era": 7, "habitat": HABITAT}),
            ("open_", (b"\x00" * 28,), {"era": 7, "habitat": HABITAT}),
            ("derive_era_key", (), {"suite_id": "s", "era": 7, "habitat_digest": HABITAT,
                                    "mlkem_ct_digest": b"ct", "purpose": "era"}),
        ):
            with self.assertRaises(EC.CustodyClosedError):
                getattr(c, name)(*args, **kwargs)

        bad = bytearray(self.parts["shards"][0])
        bad[-1] ^= 1
        failed = EC.RootCustody(
            [bytes(bad)] + self.parts["shards"][1:T], metadata=self.parts["metadata"]
        )
        with self.assertRaises(EC.CustodyValidationError):
            with failed:
                pass
        with self.assertRaises(EC.CustodyClosedError):
            failed.key_at(7)


if __name__ == "__main__":
    unittest.main()
