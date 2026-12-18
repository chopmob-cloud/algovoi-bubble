# SPDX-License-Identifier: Apache-2.0
"""Tests for shamir_split: threshold math, parameter refusals, commitments."""

import itertools
import unittest

import shamir_split as S


class SplitCombineTests(unittest.TestCase):
    def test_all_threshold_subsets_reconstruct_a_32_byte_secret(self):
        secret = bytes(range(32))
        split = S.split(secret, threshold=3, shares=5)
        self.assertEqual(split["k"], 3)
        self.assertEqual(split["n"], 5)
        self.assertEqual(split["version"], 1)
        self.assertEqual(len(split["shards"]), 5)
        self.assertEqual(len(split["commitments"]), 5)
        for shard in split["shards"]:
            self.assertEqual(len(shard), 33)
            self.assertGreaterEqual(shard[0], 1)
            self.assertLessEqual(shard[0], 255)
        for subset in itertools.combinations(split["shards"], 3):
            self.assertEqual(S.combine(subset, threshold=3), secret)
        self.assertEqual(S.combine(split["shards"], threshold=3), secret)
        self.assertEqual(S.combine(split["shards"][:4], threshold=3), secret)

    def test_all_shards_plus_extra_order_independent(self):
        secret = b"order-independent"
        split = S.split(secret, threshold=2, shares=4)
        shards = list(reversed(split["shards"]))
        self.assertEqual(S.combine(shards, threshold=2), secret)
        self.assertEqual(S.combine(shards[1:3], threshold=2), secret)

    def test_threshold_one_and_threshold_equals_shares(self):
        secret = b"k1-secret"
        split1 = S.split(secret, threshold=1, shares=3)
        for shard in split1["shards"]:
            self.assertEqual(S.combine([shard], threshold=1), secret)
        split_all = S.split(secret, threshold=4, shares=4)
        self.assertEqual(S.combine(split_all["shards"], threshold=4), secret)

    def test_split_is_randomised_per_call(self):
        secret = b"fresh-coefficients"
        a = S.split(secret, threshold=2, shares=3)
        b = S.split(secret, threshold=2, shares=3)
        self.assertNotEqual(a["shards"][0], b["shards"][0])
        self.assertEqual(S.combine(a["shards"][:2], threshold=2), secret)
        self.assertEqual(S.combine(b["shards"][:2], threshold=2), secret)

    def test_shards_are_distinct_and_x_ranges_over_shares(self):
        split = S.split(b"range", threshold=3, shares=5)
        xs = [shard[0] for shard in split["shards"]]
        self.assertEqual(xs, [1, 2, 3, 4, 5])
        payloads = [shard[1:] for shard in split["shards"]]
        self.assertGreater(len(set(payloads)), 1)


class SplitParameterRefusalTests(unittest.TestCase):
    def test_bad_threshold_and_share_parameters_refused(self):
        bad = [
            (0, 3), (4, 3), (256, 256), (-1, 2), (1, 256), (1, 0),
            (True, 3), (2, False), ("2", 3), (2, "3"),
        ]
        for threshold, shares in bad:
            with self.subTest(threshold=threshold, shares=shares):
                with self.assertRaises(S.ShamirValidationError):
                    S.split(b"secret", threshold=threshold, shares=shares)

    def test_bad_secret_refused(self):
        for secret in (b"", "text", 123, None):
            with self.subTest(secret=secret):
                with self.assertRaises(S.ShamirValidationError):
                    S.split(secret, threshold=2, shares=3)


class CombineRefusalTests(unittest.TestCase):
    def setUp(self):
        self.secret = b"combine-refusals"
        self.split = S.split(self.secret, threshold=3, shares=5)
        self.shards = self.split["shards"]

    def test_too_few_shards_refused(self):
        with self.assertRaisesRegex(S.ShamirValidationError, "need at least 3"):
            S.combine(self.shards[:2], threshold=3)

    def test_duplicate_x_refused_even_when_extra(self):
        duplicate_extra = list(self.shards[:3]) + [self.shards[0]]
        with self.assertRaisesRegex(S.ShamirValidationError, "duplicate x-coordinate"):
            S.combine(duplicate_extra, threshold=3)

    def test_zero_x_shard_refused(self):
        bad = bytes([0]) + self.shards[0][1:]
        with self.assertRaisesRegex(S.ShamirValidationError, "x-coordinate 0"):
            S.combine(self.shards[:2] + [bad], threshold=3)

    def test_short_and_inconsistent_shards_refused(self):
        with self.assertRaisesRegex(S.ShamirValidationError, "too short"):
            S.combine(self.shards[:2] + [b"\x09"], threshold=3)
        short_payload = bytes([self.shards[2][0]]) + self.shards[2][1:-1]
        with self.assertRaisesRegex(S.ShamirValidationError, "inconsistent shard sizes"):
            S.combine(self.shards[:2] + [short_payload], threshold=3)

    def test_bad_shard_types_and_threshold_refused(self):
        with self.assertRaises(S.ShamirValidationError):
            S.combine(b"not-a-list", threshold=3)
        with self.assertRaises(S.ShamirValidationError):
            S.combine(self.shards[:3], threshold=0)
        with self.assertRaises(S.ShamirValidationError):
            S.combine(self.shards[:3], threshold=True)
        with self.assertRaises(S.ShamirValidationError):
            S.combine([str(s) for s in self.shards[:3]], threshold=3)
        with self.assertRaises(S.ShamirValidationError):
            S.combine(self.shards[:3] + [self.shards[0]] * 253, threshold=3)

    def test_tampered_shard_yields_wrong_secret_without_commitments(self):
        tampered = bytearray(self.shards[0])
        tampered[-1] ^= 0x01
        got = S.combine([bytes(tampered)] + self.shards[1:3], threshold=3)
        self.assertNotEqual(got, self.secret)


class CommitmentTests(unittest.TestCase):
    def setUp(self):
        self.secret = b"commitment-bound"
        self.split = S.split(self.secret, threshold=2, shares=4)
        self.shards = self.split["shards"]
        self.commitments = self.split["commitments"]

    def test_commitment_is_domain_separated_from_plain_sha256(self):
        import hashlib
        shard = self.shards[0]
        self.assertEqual(S.commitment(shard), self.commitments[0])
        self.assertNotEqual(S.commitment(shard), hashlib.sha256(shard).hexdigest())
        self.assertEqual(len(self.commitments[0]), 64)

    def test_verify_commitment_true_and_false_paths(self):
        shard = self.shards[0]
        self.assertTrue(S.verify_commitment(shard, self.commitments[0]))
        self.assertTrue(S.verify_commitment(shard, self.commitments[0].upper()))
        tampered = bytearray(shard)
        tampered[1] ^= 0x80
        self.assertFalse(S.verify_commitment(bytes(tampered), self.commitments[0]))
        self.assertFalse(S.verify_commitment(shard, "0" * 64))
        self.assertFalse(S.verify_commitment(shard, 123))
        with self.assertRaises(S.ShamirValidationError):
            S.verify_commitment("not-bytes", self.commitments[0])

    def test_combine_verified_reconstructs_and_refuses_tamper(self):
        self.assertEqual(
            S.combine_verified(
                self.shards[:2], threshold=2, commitments=self.commitments
            ),
            self.secret,
        )
        tampered = bytearray(self.shards[0])
        tampered[-1] ^= 0x01
        with self.assertRaisesRegex(S.ShamirValidationError, "commitment mismatch for shard 1"):
            S.combine_verified(
                [bytes(tampered), self.shards[1]], threshold=2,
                commitments=self.commitments,
            )

    def test_combine_verified_refuses_shifted_commitment_and_bad_commitments(self):
        # Shard 2 presented with shard 1's commitment list position is checked by x.
        with self.assertRaisesRegex(S.ShamirValidationError, "commitment mismatch for shard 2"):
            S.combine_verified(
                self.shards[1:3], threshold=2,
                commitments=[self.commitments[1], self.commitments[0],
                             self.commitments[2], self.commitments[3]],
            )
        with self.assertRaisesRegex(S.ShamirValidationError, "no matching commitment"):
            S.combine_verified(
                self.shards[:2], threshold=2, commitments=self.commitments[:1]
            )
        with self.assertRaises(S.ShamirValidationError):
            S.combine_verified(self.shards[:2], threshold=2, commitments=[])
        with self.assertRaises(S.ShamirValidationError):
            S.combine_verified(self.shards[:2], threshold=2, commitments="abc")
        with self.assertRaises(S.ShamirValidationError):
            S.combine_verified(
                self.shards[:2], threshold=2, commitments=[None, None, None, None]
            )


if __name__ == "__main__":
    unittest.main()
