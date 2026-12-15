# SPDX-License-Identifier: Apache-2.0
"""test_era_kdf.py — executable checks for charter v0.2 P1 / E3, and the
first published golden vectors (P5 seed).

Vector policy: fixed inputs, frozen expected outputs. If someone changes the
derivation, the campaign row fails here instead of drifting.
"""

import unittest

import era_kdf as K

# ---------------------------------------------------------------- vectors
# Frozen 2026-12-05. Inputs are deliberately synthetic; the point is that
# the derivation is reproducible by any third party.
VECTOR = {
    "secret": "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "suite_id": "bubble-hybrid-2026",
    "era": 7,
    "habitat_digest": "deadbeef" * 8,
    "mlkem_ct_digest": "cafebabe" * 8,
    "purpose": "era-key",
}


def _vectors():
    secret = bytes.fromhex(VECTOR["secret"])
    hd = bytes.fromhex(VECTOR["habitat_digest"])
    cd = bytes.fromhex(VECTOR["mlkem_ct_digest"])
    return secret, hd, cd


def _key(**over):
    secret, hd, cd = _vectors()
    args = dict(suite_id=VECTOR["suite_id"], era=VECTOR["era"],
                habitat_digest=hd, mlkem_ct_digest=cd, purpose=VECTOR["purpose"])
    args.update(over)
    return K.derive_era_key(secret, **args)


# Frozen 2026-12-05 (corpus v1, length-prefixed HKDF info), computed under
# cryptography 50.0.1 (host, .162). Literal, not computed: drift fails.
# The v0 literals were retired when the info encoding was hardened (Stage
# 3); the v0 corpus file is kept alongside for the record.
_FROZEN_VECTOR_KEY = "7520700bbf2130a2336dbfe78d09bfb0bd3f2f8c00cdbcd1214aa6edd7d3295c"
_FROZEN_CHAIN = [
    "699d2018520ad7f1ac7a8a909e9561392661b7034daa976e3d45743f4741644f",
    "8dd78b6d0f44a11a231231e17712bf941019f29206d053b77c66be8cfb35cc55",
    "43bd5c701270bcfc86cac803da8e30fa012f508d3e9d22af6b5195795a789407",
]


class GoldenVectorTests(unittest.TestCase):
    def test_the_published_vector_reproduces(self):
        # Frozen expected output, computed 2026-12-05 under cryptography
        # 50.0.1 (host) and re-verified under 51.0.1 (venv) — see register.
        expected = _FROZEN_VECTOR_KEY
        self.assertEqual(_key().hex(), expected)

    def test_the_vector_is_deterministic_across_calls(self):
        self.assertEqual(_key(), _key())

    def test_the_ratchet_chain_vector_reproduces(self):
        secret, hd, cd = _vectors()
        chain = K.era_key_chain(secret, range(3), suite_id=VECTOR["suite_id"],
                                habitat_digest=hd, mlkem_ct_digest=cd)
        self.assertEqual([v.hex() for v in chain.values()], _FROZEN_CHAIN)
        self.assertEqual(len({v.hex() for v in chain.values()}), 3)


class FieldBindingTests_E3(unittest.TestCase):
    """E3 conformance: flipping ANY bound field changes the derived key."""

    def _assert_changes(self, **over):
        self.assertNotEqual(_key(), _key(**over))

    def test_flipping_suite_id_changes_the_key(self):
        self._assert_changes(suite_id="bubble-hybrid-2027")

    def test_flipping_era_changes_the_key(self):
        self._assert_changes(era=8)

    def test_flipping_habitat_digest_changes_the_key(self):
        self._assert_changes(habitat_digest=b"beef" * 8)

    def test_flipping_mlkem_ct_digest_changes_the_key(self):
        self._assert_changes(mlkem_ct_digest=b"beef" * 8)

    def test_flipping_purpose_changes_the_key(self):
        self._assert_changes(purpose="era-key-v2")

    def test_flipping_the_secret_changes_the_key(self):
        secret = bytes.fromhex(VECTOR["secret"])
        flipped = bytes([secret[0] ^ 1]) + secret[1:]
        self.assertNotEqual(
            K.derive_era_key(secret, suite_id=VECTOR["suite_id"], era=7,
                             habitat_digest=b"deadbeef" * 8,
                             mlkem_ct_digest=b"cafebabe" * 8,
                             purpose="era-key"),
            K.derive_era_key(flipped, suite_id=VECTOR["suite_id"], era=7,
                             habitat_digest=b"deadbeef" * 8,
                             mlkem_ct_digest=b"cafebabe" * 8,
                             purpose="era-key"))


class RatchetTests(unittest.TestCase):
    def test_consecutive_eras_give_distinct_keys(self):
        secret = bytes.fromhex(VECTOR["secret"])
        k1 = K.ratchet_step(K.ratchet_step(secret, 1), 2)
        k2 = K.ratchet_step(K.ratchet_step(secret, 2), 1)
        self.assertNotEqual(k1, k2)  # order matters; no commutative shortcut

    def test_no_inverse_is_exported(self):
        # The module exposes no function that maps an era key back to its
        # predecessor; a captured key cannot reach back.
        public = {n for n in dir(K) if not n.startswith("_")}
        banned = {"un_ratchet", "prev_key", "reverse", "decrypt_key",
                  "backstep", "unwrap"}
        self.assertFalse(public & banned)

    def test_yesterdays_key_is_not_todays_key(self):
        secret = bytes.fromhex(VECTOR["secret"])
        base = K.ratchet_step(secret, 1)
        self.assertNotEqual(base, K.ratchet_step(secret, 2))


class HardeningTests(unittest.TestCase):
    """Stage 3 regressions: each hardened weakness must stay closed."""

    def test_cross_field_collision_no_longer_yields_the_same_key(self):
        # v0 '|'-joined info let (suite='a|b', habitat=b'c') collide with
        # (suite='a', habitat=b'b|c'). Length-prefixed fields must not.
        secret = bytes.fromhex(VECTOR["secret"])
        k1 = K.derive_era_key(secret, suite_id="a|b", era=7,
                              habitat_digest=b"c", mlkem_ct_digest=b"d",
                              purpose="p")
        k2 = K.derive_era_key(secret, suite_id="a", era=7,
                              habitat_digest=b"b|c", mlkem_ct_digest=b"d",
                              purpose="p")
        self.assertNotEqual(k1, k2)

    def test_era_must_be_an_int(self):
        with self.assertRaises(TypeError):
            _key(era="7")
        with self.assertRaises(TypeError):
            _key(era=True)

    def test_negative_era_is_refused(self):
        with self.assertRaises(ValueError):
            _key(era=-1)

    def test_era_above_ceiling_is_refused(self):
        # D2 (external re-review 2026-12-05): a huge era must not be able to
        # drive unbounded era-driven work; the ceiling fails closed.
        with self.assertRaises(ValueError):
            _key(era=K.MAX_ERA + 1)
        with self.assertRaises(ValueError):
            _key(era=10**6)

    def test_era_at_ceiling_is_allowed(self):
        self.assertEqual(len(_key(era=K.MAX_ERA)), 32)

    def test_non_str_bytes_field_is_refused(self):
        """EK02 coverage: _b() must raise TypeError for non-str/bytes types.
        The mutant replaces the TypeError branch with str(x).encode(), so an
        integer field would be silently coerced. This test must kill that mutant."""
        import era_kdf as K2
        with self.assertRaises(TypeError):
            K2._b(42)
        with self.assertRaises(TypeError):
            K2._b(3.14)
        with self.assertRaises(TypeError):
            K2._b(["list"])
        # str and bytes still accepted
        self.assertEqual(K2._b("ok"), b"ok")
        self.assertEqual(K2._b(b"ok"), b"ok")

    def test_oversized_field_is_refused(self):
        """EK04 coverage: _b() must raise ValueError when field > MAX_FIELD_LEN.
        The mutant replaces the length check with 'if False:', letting oversized
        fields through. Passing MAX_FIELD_LEN+1 bytes must raise ValueError."""
        import era_kdf as K2
        oversized = b"x" * (K2.MAX_FIELD_LEN + 1)
        with self.assertRaises(ValueError):
            K2._b(oversized)
        # exactly at the limit is allowed
        at_limit = b"x" * K2.MAX_FIELD_LEN
        self.assertEqual(len(K2._b(at_limit)), K2.MAX_FIELD_LEN)


class EmptyDigestRefused(unittest.TestCase):
    """L2: an empty digest field binds nothing, so it must be refused."""

    def test_empty_habitat_digest_is_refused(self):
        with self.assertRaises(ValueError):
            K.derive_era_key(b"secret", suite_id="g", era=1,
                             habitat_digest=b"", mlkem_ct_digest=b"c",
                             purpose="p")

    def test_empty_mlkem_ct_digest_is_refused(self):
        with self.assertRaises(ValueError):
            K.derive_era_key(b"secret", suite_id="g", era=1,
                             habitat_digest=b"h", mlkem_ct_digest=b"",
                             purpose="p")

    def test_non_empty_digests_still_derive(self):
        key = K.derive_era_key(b"secret", suite_id="g", era=1,
                               habitat_digest=b"h", mlkem_ct_digest=b"c",
                               purpose="p")
        self.assertEqual(len(key), 32)


if __name__ == "__main__":
    unittest.main(verbosity=2)