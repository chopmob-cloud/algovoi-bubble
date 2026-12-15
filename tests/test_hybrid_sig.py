# SPDX-License-Identifier: Apache-2.0
"""test_hybrid_sig.py — A2 real hybrid P2 upgrade (2026-12-05).

The PQC half is now a genuine ML-DSA-65 key. These tests pin:
- the CSPRNG path (new_pqc_key) and the seeded path
  (pqc_key_from_seed — Rule 3: seed->public-key bytes deterministic,
  signature bytes randomized and never frozen);
- cross-scheme replay is cryptographically impossible in EITHER direction;
- I10 refusal when ML-DSA-65 is unavailable — never degrade, never skip;
- backward compatibility: the structural Ed25519-both model (frozen v2
  corpus) still verifies unchanged.

Sandbox reference model only; no live keys are handled here.
"""

import hashlib
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import sign_binding as SB

SUITE = "bubble-hybrid-suite"
ERA = 7
PAYLOAD = b"A2 hybrid checkpoint record"


@unittest.skipUnless(SB.HYBRID_PQC_AVAILABLE,
                     "I10: ML-DSA-65 absent — the conform gate FAILs instead")
class HybridPQCKeyTests(unittest.TestCase):
    def test_new_pqc_key_is_a_working_ml_dsa_key(self):
        k = SB.new_pqc_key()
        sig = k.sign(b"context probe")
        k.public_key().verify(sig, b"context probe")
        self.assertEqual(len(k.public_key().public_bytes_raw()), 1952)

    def test_pqc_key_from_seed_is_deterministic(self):
        seed = hashlib.sha256(b"hybrid-test-seed").digest()
        k1, k2 = SB.pqc_key_from_seed(seed), SB.pqc_key_from_seed(seed)
        self.assertEqual(k1.public_key().public_bytes_raw(),
                         k2.public_key().public_bytes_raw())
        self.assertEqual(len(k1.public_key().public_bytes_raw()), 1952)

    def test_seed_length_is_enforced(self):
        for bad in (bytes(31), bytes(33), "not-bytes", None):
            with self.assertRaisesRegex(ValueError, "exactly 32 bytes"):
                SB.pqc_key_from_seed(bad)


@unittest.skipUnless(SB.HYBRID_PQC_AVAILABLE,
                     "I10: ML-DSA-65 absent — the conform gate FAILs instead")
class HybridAndVerification(unittest.TestCase):
    def setUp(self):
        self.ck = Ed25519PrivateKey.from_private_bytes(
            hashlib.sha256(b"hybrid-classical").digest())
        self.pk = SB.pqc_key_from_seed(hashlib.sha256(b"hybrid-pqc").digest())
        self.bundle = SB.bundle_for(classical_key=self.ck, pqc_key=self.pk,
                                    suite_id=SUITE, era=ERA, payload=PAYLOAD)

    def _verify(self, **over):
        kw = dict(classical_public_key=self.ck.public_key(),
                  pqc_public_key=self.pk.public_key(),
                  suite_id=SUITE, era=ERA, payload=PAYLOAD)
        kw.update(over)
        return self.bundle.verify(**kw)

    def test_real_hybrid_bundle_verifies(self):
        self.assertTrue(self._verify())

    def test_pqc_half_cannot_be_replayed_as_the_classical_half(self):
        self.assertFalse(SB.verify(self.ck.public_key(), self.bundle.pqc_sig,
                                   suite_id=SUITE, era=ERA, payload=PAYLOAD))

    def test_classical_half_cannot_be_replayed_as_the_pqc_half(self):
        self.assertFalse(SB.verify(self.pk.public_key(),
                                   self.bundle.classical_sig,
                                   suite_id=SUITE, era=ERA, payload=PAYLOAD))

    def test_context_binding_holds_for_the_hybrid_bundle(self):
        self.assertFalse(self._verify(era=ERA + 1))
        self.assertFalse(self._verify(suite_id="other-suite"))
        self.assertFalse(self._verify(payload=b"different"))

    def test_missing_half_fails(self):
        self.assertFalse(SB.SignatureBundle(None, self.bundle.pqc_sig).verify(
            classical_public_key=self.ck.public_key(),
            pqc_public_key=self.pk.public_key(),
            suite_id=SUITE, era=ERA, payload=PAYLOAD))
        self.assertFalse(SB.SignatureBundle(
            self.bundle.classical_sig, None).verify(
            classical_public_key=self.ck.public_key(),
            pqc_public_key=self.pk.public_key(),
            suite_id=SUITE, era=ERA, payload=PAYLOAD))

    def test_tampered_pqc_half_fails(self):
        bad = self.bundle.pqc_sig[:-1] + bytes([self.bundle.pqc_sig[-1] ^ 0xFF])
        self.assertFalse(SB.verify(self.pk.public_key(), bad,
                                   suite_id=SUITE, era=ERA, payload=PAYLOAD))


class RefusalWithoutPQC(unittest.TestCase):
    """I10: a toolchain without ML-DSA-65 must refuse, never degrade."""

    def setUp(self):
        self._saved = SB._mldsa
        SB._mldsa = None

    def tearDown(self):
        SB._mldsa = self._saved

    def test_new_pqc_key_refuses(self):
        with self.assertRaises(RuntimeError):
            SB.new_pqc_key()

    def test_pqc_key_from_seed_refuses(self):
        with self.assertRaises(RuntimeError):
            SB.pqc_key_from_seed(bytes(32))


class BackwardCompat(unittest.TestCase):
    def test_structural_ed25519_both_model_still_verifies(self):
        # The frozen v2 corpus uses Ed25519 for BOTH halves; the library
        # must keep supporting that configuration (A2 change is additive).
        ck, pk = SB.new_key(), SB.new_key()
        b = SB.bundle_for(classical_key=ck, pqc_key=pk,
                          suite_id=SUITE, era=ERA, payload=PAYLOAD)
        self.assertTrue(b.verify(classical_public_key=ck.public_key(),
                                 pqc_public_key=pk.public_key(),
                                 suite_id=SUITE, era=ERA, payload=PAYLOAD))

    def test_same_key_in_both_roles_is_refused(self):
        # M2: one key in both roles satisfies the AND, so it is refused.
        k = SB.new_key()
        with self.assertRaises(ValueError):
            SB.bundle_for(classical_key=k, pqc_key=k,
                          suite_id=SUITE, era=ERA, payload=PAYLOAD)

    def test_verify_refuses_equal_public_keys(self):
        # M2: verification must not accept one key in both roles.
        k = SB.new_key()
        sig = SB.sign(k, suite_id=SUITE, era=ERA, payload=PAYLOAD)
        bundle = SB.SignatureBundle(sig, sig)
        self.assertFalse(bundle.verify(
            classical_public_key=k.public_key(),
            pqc_public_key=k.public_key(),
            suite_id=SUITE, era=ERA, payload=PAYLOAD))


if __name__ == "__main__":
    unittest.main(verbosity=2)
