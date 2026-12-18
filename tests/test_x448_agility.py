# SPDX-License-Identifier: Apache-2.0
"""Tests for x448_agility: RFC 7748 vectors, refusals, and hybrid combiner."""

import unittest
from unittest import mock

import x448_agility as X

# RFC 7748 section 6.2 Curve448 Diffie-Hellman test vector.
A_PRIV = (
    "9a8f4925d1519f5775cf46b04b5800d4ee9ee8bae8bc5565d498c28dd9c9baf5"
    "74a9419744897391006382a6f127ab1d9ac2d8c0a598726b"
)
A_PUB = (
    "9b08f7cc31b7e3e67d22d5aea121074a273bd2b83de09c63faa73d2c22c5d9bbc"
    "836647241d953d40c5b12da88120d53177f80e532c41fa0"
)
B_PRIV = (
    "1c306a7ac2a0e2e0990b294470cba339e6453772b075811d8fad0d1d6927c120b"
    "b5ee8972b0d3e21374c9c921b09d1b0366f10b65173992d"
)
B_PUB = (
    "3eb7a829b0cd20f5bcfc0b599b6feccf6da4627107bdb0d4f345b43027d8b972f"
    "c3e34fb4232a13ca706dcb57aec3dae07bdc1c67bf33609"
)
SHARED = (
    "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56f"
    "d2464c335543936521c24403085d59a449a5037514a879d"
)

# RFC 7748 section 5.2 X448 scalar-multiplication vectors.
SCALAR_1 = (
    "3d262fddf9ec8e88495266fea19a34d28882acef045104d0d1aae121700a779c98"
    "4c24f8cdd78fbff44943eba368f54b29259a4f1c600ad3"
)
U_1 = (
    "06fce640fa3487bfda5f6cf2d5263f8aad88334cbd07437f020f08f9814dc031dd"
    "bdc38c19c6da2583fa5429db94ada18aa7a7fb4ef8a086"
)
OUT_1 = (
    "ce3e4ff95a60dc6697da1db1d85e6afbdf79b50a2412d7546d5f239fe14fbaad"
    "eb445fc66a01b0779d98223961111e21766282f73dd96b6f"
)
SCALAR_2 = (
    "203d494428b8399352665ddca42f9de8fef600908e0d461cb021f8c538345dd77c"
    "3e4806e25f46d3315c44e0a5b4371282dd2c8d5be3095f"
)
U_2 = (
    "0fbcc2f993cd56d3305b0b7d9e55d4c1a8fb5dbb52f8e9a1e9b6201b165d015894"
    "e56c4d3570bee52fe205e28a78b91cdfbde71ce8d157db"
)
OUT_2 = (
    "884a02576239ff7a2f2f63b2db6a9ff37047ac13568e1e30fe63c4a7ad1b3ee3a"
    "5700df34321d62077e63633c575c1c954514e99da7c179d"
)

HYBRID_VECTOR = "5d619df1068707d6a932df66fb640e74fbbaa346bc047d2b8412f55f0244192d"


class Rfc7748Tests(unittest.TestCase):
    def test_curve448_diffie_hellman_vector(self):
        a = bytes.fromhex(A_PRIV)
        b = bytes.fromhex(B_PRIV)
        self.assertEqual(X.public_key_from_private(a).hex(), A_PUB)
        self.assertEqual(X.public_key_from_private(b).hex(), B_PUB)
        self.assertEqual(X.exchange(a, bytes.fromhex(B_PUB)).hex(), SHARED)
        self.assertEqual(X.exchange(b, bytes.fromhex(A_PUB)).hex(), SHARED)

    def test_rfc7748_scalar_multiplication_vectors(self):
        self.assertEqual(X.exchange(bytes.fromhex(SCALAR_1), bytes.fromhex(U_1)).hex(), OUT_1)
        self.assertEqual(X.exchange(bytes.fromhex(SCALAR_2), bytes.fromhex(U_2)).hex(), OUT_2)


class KeyGenerationTests(unittest.TestCase):
    def test_seeded_keypair_is_deterministic_and_consistent(self):
        seed = bytes(range(56))
        priv, pub = X.generate_keypair(seed)
        self.assertEqual(priv, seed)
        self.assertEqual(len(pub), 56)
        self.assertEqual(pub, X.public_key_from_private(priv))
        self.assertEqual(X.generate_keypair(seed), (priv, pub))

    def test_generated_keypairs_agree_and_are_distinct(self):
        a_priv, a_pub = X.generate_keypair()
        b_priv, b_pub = X.generate_keypair()
        self.assertEqual(len(a_priv), 56)
        self.assertEqual(len(a_pub), 56)
        self.assertNotEqual(a_priv, b_priv)
        self.assertEqual(X.exchange(a_priv, b_pub), X.exchange(b_priv, a_pub))
        self.assertEqual(len(X.exchange(a_priv, b_pub)), 56)

    def test_seeded_keypair_refuses_wrong_seed_length(self):
        with self.assertRaisesRegex(X.X448ValidationError, "exactly 56 bytes"):
            X.generate_keypair(b"x" * 55)

    def test_toolchain_gate_refuses_when_unavailable(self):
        with mock.patch.object(X, "_X448_AVAILABLE", False):
            with self.assertRaises(X.X448Unavailable):
                X.generate_keypair()
            with self.assertRaises(X.X448Unavailable):
                X.exchange(bytes(56), bytes(56))
            with self.assertRaises(X.X448Unavailable):
                X.hybrid_combine(bytes(56), bytes(32), transcript=b"t")


class ExchangeRefusalTests(unittest.TestCase):
    def test_private_key_length_is_enforced_before_crypto(self):
        with self.assertRaisesRegex(X.X448ValidationError, "exactly 56 bytes"):
            X.public_key_from_private(b"x" * 55)

    def test_peer_public_key_length_is_enforced_before_crypto(self):
        with self.assertRaisesRegex(X.X448ValidationError, "exactly 56 bytes"):
            X.exchange(bytes(range(56)), b"x" * 55)

    def test_non_bytes_inputs_are_refused(self):
        with self.assertRaises(X.X448ValidationError):
            X.public_key_from_private("not bytes")
        with self.assertRaises(X.X448ValidationError):
            X.exchange(bytes(range(56)), "not bytes")

    def test_released_memoryview_is_refused_with_named_error(self):
        view = memoryview(bytearray(56))
        view.release()
        with self.assertRaisesRegex(X.X448ValidationError, "must be bytes"):
            X.exchange(view, bytes(range(56)))
        mlkem_view = memoryview(bytearray(32))
        mlkem_view.release()
        with self.assertRaisesRegex(X.X448ValidationError, "must be bytes"):
            X.hybrid_combine(bytes(56), mlkem_view, transcript=b"t")

    def test_zero_peer_key_is_refused_by_cryptography_and_wrapped(self):
        with self.assertRaises(X.X448ValidationError):
            X.exchange(bytes(range(1, 57)), bytes(56))

    def test_all_zero_shared_secret_guard_raises_named_error(self):
        class _FakePrivate:
            def exchange(self, peer):
                return bytes(56)

        class _FakeFactory:
            @staticmethod
            def from_private_bytes(raw):
                return _FakePrivate()

            @staticmethod
            def from_public_bytes(raw):
                return object()

        with mock.patch.object(X, "X448PrivateKey", _FakeFactory), \
                mock.patch.object(X, "X448PublicKey", _FakeFactory):
            with self.assertRaisesRegex(X.X448ValidationError, "all-zero"):
                X.exchange(bytes(56), bytes(56))


class HybridCombinerTests(unittest.TestCase):
    def test_hybrid_vector_is_frozen(self):
        got = X.hybrid_combine(
            bytes(range(56)), bytes(range(32)), transcript=b"bubble test transcript"
        )
        self.assertEqual(got.hex(), HYBRID_VECTOR)
        self.assertEqual(len(got), 32)

    def test_transcript_and_suite_are_bound(self):
        x, m = bytes(range(56)), bytes(range(32))
        base = X.hybrid_combine(x, m, transcript=b"t1")
        self.assertNotEqual(base, X.hybrid_combine(x, m, transcript=b"t2"))
        self.assertNotEqual(
            base, X.hybrid_combine(x, m, transcript=b"t1", suite="other-suite")
        )
        self.assertEqual(base, X.hybrid_combine(x, m, transcript=b"t1", suite=X.SUITE_ID))

    def test_each_shared_secret_changes_the_output(self):
        x, m = bytes(range(56)), bytes(range(32))
        base = X.hybrid_combine(x, m, transcript=b"t")
        self.assertNotEqual(base, X.hybrid_combine(bytes(reversed(x)), m, transcript=b"t"))
        self.assertNotEqual(base, X.hybrid_combine(x, bytes(reversed(m)), transcript=b"t"))

    def test_suite_with_lone_surrogate_is_refused_with_named_error(self):
        with self.assertRaisesRegex(X.X448ValidationError, "valid UTF-8"):
            X.hybrid_combine(
                bytes(56), bytes(32), transcript=b"t", suite="a\ud800b"
            )

    def test_hybrid_exchange_matches_combine(self):
        a_priv, a_pub = X.generate_keypair()
        b_priv, b_pub = X.generate_keypair()
        mlkem_secret = bytes(range(32))
        left = X.hybrid_exchange(
            a_priv, b_pub, mlkem_shared=mlkem_secret, transcript=b"transcript"
        )
        right = X.hybrid_combine(
            X.exchange(b_priv, a_pub), mlkem_secret, transcript=b"transcript"
        )
        self.assertEqual(left, right)

    def test_hybrid_refuses_bad_lengths_empty_transcript_and_bad_suite(self):
        x, m = bytes(56), bytes(32)
        cases = [
            (dict(x448_shared=bytes(55), mlkem_shared=m, transcript=b"t"), "X448 shared secret"),
            (dict(x448_shared=x, mlkem_shared=bytes(31), transcript=b"t"), "ML-KEM-768 shared secret"),
            (dict(x448_shared=x, mlkem_shared=m, transcript=b""), "transcript must not be empty"),
            (dict(x448_shared=x, mlkem_shared=m, transcript=b"t", suite=""), "suite must be a non-empty string"),
            (dict(x448_shared="x", mlkem_shared=m, transcript=b"t"), "X448 shared secret must be bytes"),
        ]
        for kwargs, pattern in cases:
            with self.subTest(pattern=pattern):
                with self.assertRaisesRegex(X.X448ValidationError, pattern):
                    X.hybrid_combine(**kwargs)


if __name__ == "__main__":
    unittest.main()
